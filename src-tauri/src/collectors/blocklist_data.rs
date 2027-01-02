//! Curated 100% offline domain blocklists + safe local `.txt` blocklist file loader.
//!
//! Supports standard offline blocklist files placed in:
//! - Windows: `%APPDATA%\LumenVein\blocklists\*.txt`
//! - Linux:   `~/.config/lumenvein/blocklists/*.txt`
//! (Existing files in legacy `NetPulse\blocklists` are migrated automatically on first launch.)
//! Accepted formats: hosts (`0.0.0.0 domain`), AdGuard/EasyList (`||domain^`), or plain domain per line.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::collectors::shield::validate_domain;
use crate::collectors::storage;

const MAX_IMPORTED_DOMAINS: usize = 1_500_000;
const MAX_SINGLE_FILE_BYTES: u64 = 30 * 1024 * 1024; // 30 MB cap per local file

/// Memory-compact immutable sorted domain set backed by a single contiguous UTF-8 byte arena
/// (`Box<[u8]>`) + `u32` offsets (`Box<[u32]>`).
/// Holds 1,000,000+ domains in ~22 MB of RAM (vs ~115 MB for `HashSet<String>`) with zero
/// per-string heap fragmentation and O(log N) (~150ns) lock-free lookup.
#[derive(Debug, Default)]
pub struct CompactDomainSet {
    data: Box<[u8]>,
    offsets: Box<[u32]>,
}

impl CompactDomainSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_vec(mut domains: Vec<String>) -> Self {
        if domains.is_empty() {
            return Self::empty();
        }
        domains.sort_unstable();
        domains.dedup();
        if domains.len() > MAX_IMPORTED_DOMAINS {
            domains.truncate(MAX_IMPORTED_DOMAINS);
        }

        let total_bytes: usize = domains.iter().map(|d| d.len()).sum();
        if total_bytes > u32::MAX as usize {
            return Self::empty();
        }

        let mut data = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(domains.len() + 1);
        offsets.push(0u32);

        for d in domains {
            data.extend_from_slice(d.as_bytes());
            offsets.push(data.len() as u32);
        }

        Self {
            data: data.into_boxed_slice(),
            offsets: offsets.into_boxed_slice(),
        }
    }

    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, domain: &str) -> bool {
        let n = self.len();
        if n == 0 {
            return false;
        }
        let needle = domain.as_bytes();
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = self.offsets[mid] as usize;
            let end = self.offsets[mid + 1] as usize;
            match self.data[start..end].cmp(needle) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

pub const MALWARE_PHISHING_DOMAINS: &[&str] = &[
    "malware-test.netpulse.local",
    "phishing-test.netpulse.local",
    // Cryptojackers / web miners
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "cryptoloot.pro",
    "crypto-loot.com",
    "minero.cc",
    "webminepool.com",
    "jsecoin.com",
    "ppoi.org",
    "monerominer.rocks",
    "miner.pr0gramm.com",
    "deepminer.net",
    "coinerra.com",
    "inwemo.com",
    "ad-miner.com",
    "webmine.cz",
    "browsermine.com",
    "cryptonoter.com",
    "cnhv.co",
    "coin-have.com",
    "minemytraffic.com",
    "afminer.com",
    "load.jsecoin.com",
    "reasedoper.pw",
    "mataharirama.xyz",
    "listat.biz",
    "lmodr.biz",
    // PUPs / adware / browser hijackers
    "installmac.com",
    "mackeeper.com",
    "zeobit.com",
    "mysearchdial.com",
    "search.conduit.com",
    "search.babylon.com",
    "asktoolbar.com",
    "delta-search.com",
    "sweet-page.com",
    "mystartsearch.com",
    "nationzoom.com",
    "istartsurf.com",
    "omiga-plus.com",
    "trovi.com",
    "searchult.com",
    "snap.do",
    "v9.com",
    "22find.com",
    "qvo6.com",
    "portaldosites.com",
    "opencandy.com",
    "installcore.com",
    "somoto.com",
    "ironcore.com",
    "mindspark.com",
    "myway.com",
    "funmoods.com",
    "sweetim.com",
    "incredibar.com",
    "avgtoolbar.com",
    "searchnu.com",
    "searchqu.com",
    "mixidj.com",
    "clarosearch.com",
    "istart123.com",
    "oursurfing.com",
    "mystart.com",
    "driverupdate.net",
    "driverwhiz.com",
    "reimageplus.com",
    "pcmechanic.com",
    "systweak.com",
    "regcleanpro.com",
    "advancedsystemprotector.com",
    "d3iz6lralvg77g.cloudfront.net",
    // Known brand phishing & fake gift/crypto drainer domains
    "steamcommunlty.com",
    "steamcommunnity.com",
    "steampowered-gift.xyz",
    "steam-nitro.com",
    "discord-nitro-free.xyz",
    "dlscord.gift",
    "discorcl.com",
    "dlscord-app.com",
    "discord-app.net",
    "discordgift.site",
    "paypa1-secure.com",
    "paypal-verify-account.xyz",
    "metamask-verify.xyz",
    "metamask-wallet-sync.xyz",
    "binance-airdrop.xyz",
    "coinbase-verify.xyz",
    "trustwallet-sync.xyz",
    "free-robux-generator.xyz",
    "download-manager-free.xyz",
];

pub const SCAMS_SUSPICIOUS_DOMAINS: &[&str] = &[
    "scam-test.netpulse.local",
    // Pop-unders, malvertising, redirectors & shady ad CDNs (including acscdn.com!)
    "acscdn.com",
    "acint.net",
    "adcash.com",
    "ufpcdn.com",
    "onclkds.com",
    "onclickalgo.com",
    "onclickmax.com",
    "onclicktop.com",
    "onclickclear.com",
    "onclickperformance.com",
    "onclickprediction.com",
    "onclicksuper.com",
    "exosrv.com",
    "exoclick.com",
    "realsrv.com",
    "tsyndicate.com",
    "pemsrv.com",
    "wpadmngr.com",
    "magsrv.com",
    "a.magsrv.com",
    "s.magsrv.com",
    "popads.net",
    "c1.popads.net",
    "c2.popads.net",
    "popcash.net",
    "cdn.popcash.net",
    "propellerads.com",
    "propellerclick.com",
    "propu.sh",
    "monetag.com",
    "alwingulla.com",
    "glimtors.net",
    "deloplen.com",
    "dolohen.com",
    "pushame.com",
    "pushwhy.com",
    "notix.io",
    "adsterra.com",
    "highperformanceformat.com",
    "topcreativeformat.com",
    "effectivegatecpm.com",
    "profitablegatecpm.com",
    "highcpmgate.com",
    "highcpmrevenuegate.com",
    "pl19843951.highrevenuegate.com",
    "hilltopads.net",
    "hilltopads.com",
    "clickadu.com",
    "clickaine.com",
    "admaven.com",
    "d3al52d8cojds7.cloudfront.net",
    "juicyads.com",
    "poweredby.jads.co",
    "trafficjunky.net",
    "trafficjunky.com",
    "trafficstars.com",
    "trafficfactory.biz",
    "trafficforce.com",
    "ero-advertising.com",
    "plugrush.com",
    "galaksion.com",
    "rollerads.com",
    "mondiad.com",
    "evadav.com",
    "richpush.co",
    "pushground.com",
    "zeropark.com",
    "zeroredirect1.com",
    "zeroredirect2.com",
    "mgid.com",
    "jsc.mgid.com",
    "servicer.mgid.com",
    "revcontent.com",
    "trends.revcontent.com",
    "a-ads.com",
    "coinzilla.com",
    "bitmedia.io",
    "cointraffic.io",
    "adspyglass.com",
    "a.adtng.com",
    "adtng.com",
    "bidgear.com",
    "adskeeper.com",
    "adskeeper.co.uk",
    "bidvertiser.com",
    "infolinks.com",
    "chitika.net",
    "viglink.com",
    "skimresources.com",
    "intellitxt.com",
    "kontera.com",
    "adreactor.com",
    "adxpansion.com",
    "traffichunt.com",
    "clickadilla.com",
    "popmyads.com",
    "popunder.net",
    "ad-maven.com",
    "clkmon.com",
    "clksite.com",
    "clkrev.com",
    "go2cloud.org",
    "hasoffers.com",
    "trk.track.com",
    "voluumtrk.com",
    "voluumtrk2.com",
    "bemobtrk.com",
    "redtrack.io",
    "binom.org",
    // IP Loggers & deceptive link trackers
    "grabify.link",
    "iplogger.org",
    "iplogger.com",
    "iplogger.ru",
    "2no.co",
    "yip.su",
    "blasze.tk",
    "ps3cfw.com",
    "lovebird.guru",
    "trulove.guru",
    "dateing.club",
    "otherhalf.life",
    "shrekis.life",
    "headshot.monster",
    "gaming-at-my.best",
    "progaming.monster",
    "yourmy.monster",
    "imageshare.best",
    "screenshot.best",
    "gamingfun.me",
    "catsnthing.com",
    "catsnthings.fun",
    "curiouscat.club",
    "joinmy.site",
    "fortnitechat.site",
    "fortnight.space",
    "freegiftcards.co",
    "stopify.co",
    "leancoding.co",
    "spottyfly.com",
    "bmwforum.co",
    "quickmessage.us",
    "xn--sptify-1xa.com",
    // Aggressive ad-gate shorteners / fake download traps
    "adf.ly",
    "atominik.com",
    "ay.gy",
    "j.gs",
    "q.gs",
    "bc.vc",
    "ouo.io",
    "ouo.press",
    "shorte.st",
    "sh.st",
    "linkvertise.com",
    "linkvertise.net",
    "work.ink",
    "loot-link.com",
    "lootdest.org",
    "lootlinks.co",
    "direct-link.net",
    "file-link.net",
    "mboost.me",
    "sub2unlock.com",
    "sub2unlock.net",
    "rekonise.com",
    "boost.ink",
    "shrinkme.io",
    "exe.io",
    "fc.lc",
    "cuty.io",
    "za.gl",
    "gplinks.co",
    "droplink.co",
    "teraboxlink.com",
];

pub const TRACKER_DOMAINS: &[&str] = &[
    "tracker-test.netpulse.local",
    // User-reported & ubiquitous web analytics beacons!
    "histats.com",
    "s10.histats.com",
    "s4.histats.com",
    "cloudflareinsights.com",
    "static.cloudflareinsights.com",
    "google-analytics.com",
    "ssl.google-analytics.com",
    "www.google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "statcounter.com",
    "c.statcounter.com",
    "mc.yandex.ru",
    "metrika.yandex.ru",
    "an.yandex.ru",
    "counter.yadro.ru",
    "top-fwz1.mail.ru",
    "alexametrics.com",
    "certify.alexametrics.com",
    // Major Ad Networks & RTB exchanges
    "doubleclick.net",
    "g.doubleclick.net",
    "ad.doubleclick.net",
    "stats.g.doubleclick.net",
    "googlesyndication.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "fundingchoicesmessages.google.com",
    "amazon-adsystem.com",
    "aax.amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "static.criteo.net",
    "gum.criteo.com",
    "rubiconproject.com",
    "fastlane.rubiconproject.com",
    "pubmatic.com",
    "ads.pubmatic.com",
    "openx.net",
    "adnxs.com",
    "ib.adnxs.com",
    "adsrvr.org",
    "match.adsrvr.org",
    "casalemedia.com",
    "htlb.casalemedia.com",
    "smartadserver.com",
    "advertising.com",
    "outbrain.com",
    "widgets.outbrain.com",
    "taboola.com",
    "cdn.taboola.com",
    "trc.taboola.com",
    "adroll.com",
    "s.adroll.com",
    "bidswitch.net",
    "sharethrough.com",
    "indexww.com",
    "lijit.com",
    "spotxchange.com",
    "teads.tv",
    "a.teads.tv",
    "triplelift.com",
    "3lift.com",
    "yieldmo.com",
    "zemanta.com",
    "33across.com",
    "gumgum.com",
    "kargo.com",
    "media.net",
    "contextual.media.net",
    "undertone.com",
    "conversantmedia.com",
    "dotomi.com",
    "mathtag.com",
    "rlcdn.com",
    "tapad.com",
    "agkn.com",
    "pippio.com",
    "id5-sync.com",
    "liadm.com",
    "crwdcntrl.net",
    "eyeota.net",
    "imrworldwide.com",
    "moatads.com",
    "doubleverify.com",
    "adsafeprotected.com",
    "integralads.com",
    "sb.scorecardresearch.com",
    "b.scorecardresearch.com",
    "pixel.quantserve.com",
    "edge.quantserve.com",
    "w55c.net",
    "turn.com",
    "contextweb.com",
    "sonobi.com",
    "sovrn.com",
    "districtm.io",
    "pub.network",
    "snigelweb.com",
    "nitropay.com",
    "ezoic.net",
    "mediavine.com",
    "adthrive.com",
    "raptive.com",
    "freestar.com",
    "playwire.com",
    "venatusmedia.com",
    "adform.net",
    "track.adform.net",
    "serving-sys.com",
    "sizmek.com",
    "flashtalking.com",
    "innovid.com",
    "springserve.com",
    "connatix.com",
    "primis.tech",
    "anyclip.com",
    "vidazoo.com",
    "unruly.co",
    "nativo.com",
    "stackadapt.com",
    "simpli.fi",
    "ipredictive.com",
    "yieldlove.com",
    "richaudience.com",
    "seedtag.com",
    "rtbhouse.com",
    "creativecdn.com",
    // Social pixels & cross-site trackers
    "pixel.facebook.com",
    "an.facebook.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "static.ads-twitter.com",
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "log-va.tiktokv.com",
    "mon-va.tiktokv.com",
    "analytics.s3.amazonaws.com",
    "bat.bing.com",
    "clarity.ms",
    "c.clarity.ms",
    "snap.licdn.com",
    "px.ads.linkedin.com",
    "tr.snapchat.com",
    "sc-static.net",
    "ct.pinterest.com",
    "events.reddit.com",
    "alb.reddit.com",
    // OS & App Telemetry
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "oca.telemetry.microsoft.com",
    "browser.events.data.msn.com",
    "events.data.microsoft.com",
    "self.events.data.microsoft.com",
    "pipe.aria.microsoft.com",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
    "metrics.icloud.com",
    "metrics.apple.com",
    "telemetry.nvidia.com",
    "events.gfe.nvidia.com",
    // Session replay, heatmaps, mobile attribution & telemetry endpoints (subdomain-specific only — issue #17)
    "static.hotjar.com",
    "script.hotjar.com",
    "vars.hotjar.com",
    "rs.fullstory.com",
    "edge.fullstory.com",
    "api.mixpanel.com",
    "api-js.mixpanel.com",
    "cdn.mxpnl.com",
    "api.segment.io",
    "cdn.segment.com",
    "api.amplitude.com",
    "api2.amplitude.com",
    "events.appsflyer.com",
    "launches.appsflyer.com",
    "app.adjust.com",
    "s2s.adjust.com",
    "api2.branch.io",
    "cdn.branch.io",
    "dpm.demdex.net",
    "beacon.krxd.net",
    "tags.bluekai.com",
    "loadm.exelator.com",
    "omtrdc.net",
    "2o7.net",
    "assets.adobedtm.com",
    "cdn.mouseflow.com",
    "script.crazyegg.com",
    "cdn.luckyorange.com",
    "heapanalytics.com",
    "trk.kissmetrics.com",
    "static.chartbeat.com",
    "ping.chartbeat.net",
    "cdn.parsely.com",
    "rum-static.pingdom.net",
    "cdn.lr-ingest.io",
    "rec.smartlook.com",
    "cdn.inspectlet.com",
    "logx.optimizely.com",
    "cdn.optimizely.com",
    "dev.visualwebsiteoptimizer.com",
    "notify.bugsnag.com",
    "sessions.bugsnag.com",
    "nr-data.net",
    "bam.nr-data.net",
    "js-agent.newrelic.com",
    "browser.sentry-cdn.com",
    "o0.ingest.sentry.io",
    "adcolony.com",
    "unityads.unity3d.com",
    "data.flurry.com",
    "live.chartboost.com",
    "ads.api.vungle.com",
    "d.applovin.com",
    "ads.mopub.com",
    "telemetry.inmobi.com",
    "ws.tapjoyads.com",
    "outcome-ssp.supersonicads.com",
    "cdn.onesignal.com",
    "sdk.iad-01.braze.com",
    "wzrkt.com",
    "control.kochava.com",
    "sdk-api-v1.singular.net",
    "track.tenjin.com",
    "cdn.permutive.com",
    "tags.crwdcntrl.net",
    "idsync.rlcdn.com",
    "pixel.rubiconproject.com",
    "comcluster.cxense.com",
    "cdn.tinypass.com",
    "nexus.ensighten.com",
    "tags.tiqcdn.com",
];

pub const ADULT_DOMAINS: &[&str] = &[
    "adult-test.netpulse.local",
    "adult-test.lumenvein.local",
    // Major global tube & adult platforms
    "pornhub.com",
    "pornhubpremium.com",
    "phncdn.com",
    "xvideos.com",
    "xvideos2.com",
    "xvideos3.com",
    "xvideos.es",
    "xv-ru.com",
    "xnxx.com",
    "xnxx.tv",
    "xnxx.es",
    "xnxx2.com",
    "xnxx3.com",
    "xhamster.com",
    "xhamster2.com",
    "xhamster3.com",
    "xhamsterlive.com",
    "xhcdn.com",
    "redtube.com",
    "youporn.com",
    "ypncdn.com",
    "tube8.com",
    "spankbang.com",
    "spankwire.com",
    "eporner.com",
    "txxx.com",
    "hclips.com",
    "upornia.com",
    "vjav.com",
    "tnaflix.com",
    "empflix.com",
    "beeg.com",
    "motherless.com",
    "heavy-r.com",
    "efukt.com",
    "daftsex.com",
    "hqporner.com",
    "sxyprn.com",
    "ixxx.com",
    "porn.com",
    "porntrex.com",
    "pornone.com",
    "porntube.com",
    "porn300.com",
    "pornhat.com",
    "porndoe.com",
    "pornmd.com",
    "pornktube.com",
    "gotporn.com",
    "drtuber.com",
    "sunporno.com",
    "nuvid.com",
    "fapello.com",
    "coomer.su",
    "coomer.party",
    "kemono.su",
    "erome.com",
    "redgifs.com",
    "scrolller.com",
    "bunkr.sk",
    "bunkr.si",
    "bunkr.cr",
    "simpcity.su",
    "thothub.to",
    "thothub.ch",
    "thisvid.com",
    "vporn.com",
    "fuq.com",
    "tubegalore.com",
    "alohatube.com",
    "xbabe.com",
    "xxxbunker.com",
    "4tube.com",
    "fux.com",
    "keezmovies.com",
    "extremetube.com",
    "slutload.com",
    "youjizz.com",
    "jizzbunker.com",
    "pornhd.com",
    "hdpornvideo.xxx",
    "anysex.com",
    "anyporn.com",
    "sexvid.xxx",
    "sextube.com",
    "sex.com",
    "xxx.com",
    "serviporno.com",
    "petardas.com",
    "torbe.com",
    "culonas.com",
    "vercomicsporno.com",
    "chochox.com",
    // Studios & subscription sites
    "brazzers.com",
    "bangbros.com",
    "realitykings.com",
    "naughtyamerica.com",
    "mofos.com",
    "fakehub.com",
    "blacked.com",
    "tushy.com",
    "vixen.com",
    "deeper.com",
    "evilangel.com",
    "kink.com",
    "teamskeet.com",
    "digitalplayground.com",
    "twistys.com",
    "babes.com",
    "playboyplus.com",
    "penthouse.com",
    "hustler.com",
    "onlyfans.com",
    "fansly.com",
    "manyvids.com",
    "clips4sale.com",
    "loyalfans.com",
    "justfor.fans",
    // Live cam networks
    "chaturbate.com",
    "stripchat.com",
    "bongacams.com",
    "livejasmin.com",
    "cam4.com",
    "camsoda.com",
    "myfreecams.com",
    "flirt4free.com",
    "imlive.com",
    "streamate.com",
    "jerkmate.com",
    "camwhores.tv",
    "recu.me",
    "stripcash.com",
    // Hentai, NSFW comics & dating
    "rule34.xxx",
    "rule34.paheal.net",
    "rule34video.com",
    "nhentai.net",
    "hanime.tv",
    "hentaihaven.xxx",
    "hentaifoundry.com",
    "e-hentai.org",
    "exhentai.org",
    "hitomi.la",
    "gelbooru.com",
    "danbooru.donmai.us",
    "sankakucomplex.com",
    "e621.net",
    "luscious.net",
    "tsumino.com",
    "multporn.net",
    "hentaigasm.com",
    "adultfriendfinder.com",
    "fetlife.com",
    "ashleymadison.com",
    "chaturbate.eu",
    // Adult ad networks
    "exoclick.com",
    "trafficjunky.net",
    "trafficjunky.com",
    "juicyads.com",
    "ero-advertising.com",
    "plugrush.com",
    "trafficfactory.biz",
];

pub fn blocklists_dir() -> Option<PathBuf> {
    let dir = storage::data_dir()?.join("blocklists");
    let _ = fs::create_dir_all(&dir);
    Some(dir)
}

/// Loads user-placed local offline blocklist files (`.txt`, `.list`, `.hosts`) from `blocklists/`
/// into a memory-compact `CompactDomainSet`.
/// Safely skips symlinks, oversized files (>30MB), HTML pages, comments, and invalid domains.
pub fn load_local_blocklists() -> (CompactDomainSet, u32) {
    let mut raw_domains: Vec<String> = Vec::new();
    let mut file_count = 0u32;

    let Some(dir) = blocklists_dir() else {
        return (CompactDomainSet::empty(), 0);
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return (CompactDomainSet::empty(), 0);
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !is_allowed_blocklist_file(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SINGLE_FILE_BYTES {
            continue;
        }

        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        file_count += 1;
        let reader = BufReader::new(file);
        let mut checked_header = false;
        let mut looks_like_html = false;

        for line in reader.lines().map_while(Result::ok) {
            if !checked_header {
                let trimmed_hdr = line.trim().trim_start_matches('\u{FEFF}').to_ascii_lowercase();
                if !trimmed_hdr.is_empty() {
                    checked_header = true;
                    if trimmed_hdr.starts_with("<!doctype html") || trimmed_hdr.starts_with("<html") {
                        looks_like_html = true;
                        break;
                    }
                }
            }
            if let Some(dom) = parse_blocklist_line(&line) {
                raw_domains.push(dom);
                // Keep temporary Vec bounded even if multiple massive files overlap
                if raw_domains.len() >= MAX_IMPORTED_DOMAINS.saturating_add(250_000) {
                    raw_domains.sort_unstable();
                    raw_domains.dedup();
                    if raw_domains.len() >= MAX_IMPORTED_DOMAINS {
                        break;
                    }
                }
            }
        }
        if looks_like_html {
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("blocklist");
            crate::collectors::record_warning(format!(
                "El archivo local '{}' parece una página HTML (no una lista de dominios) y fue omitido.",
                fname
            ));
        }

        // Deduplicate after each file to keep peak RAM low
        raw_domains.sort_unstable();
        raw_domains.dedup();
        if raw_domains.len() >= MAX_IMPORTED_DOMAINS {
            raw_domains.truncate(MAX_IMPORTED_DOMAINS);
            break;
        }
    }

    (CompactDomainSet::from_vec(raw_domains), file_count)
}

fn is_allowed_blocklist_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "txt" | "list" | "hosts"
    )
}

/// Parses hosts (`0.0.0.0 foo.com`), AdGuard (`||foo.com^`), or plain domain lines safely.
fn parse_blocklist_line(raw: &str) -> Option<String> {
    let line = raw.trim();
    if line.is_empty()
        || line.starts_with('#')
        || line.starts_with('!')
        || line.starts_with('[')
        || line.starts_with("@@")
    {
        return None;
    }

    // Strip inline comments
    let without_comment = line.split('#').next().unwrap_or("").trim();
    if without_comment.is_empty() {
        return None;
    }

    // AdGuard / EasyList domain rule: `||example.com^` or `||example.com^$third-party`
    if let Some(rest) = without_comment.strip_prefix("||") {
        let candidate = rest.split(['^', '/', '$', '*']).next().unwrap_or("").trim();
        return validate_domain(candidate).ok();
    }

    // Hosts file format: `0.0.0.0 example.com` or `127.0.0.1 example.com`
    let mut parts = without_comment.split_whitespace();
    let first = parts.next()?;
    if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
        let second = parts.next()?;
        return validate_domain(second).ok();
    }

    // Plain domain per line
    if parts.next().is_none() {
        return validate_domain(first).ok();
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_adguard_and_plain_blocklist_formats() {
        assert_eq!(
            parse_blocklist_line("0.0.0.0 acscdn.com # inline comment"),
            Some("acscdn.com".to_string())
        );
        assert_eq!(
            parse_blocklist_line("127.0.0.1 s10.histats.com"),
            Some("s10.histats.com".to_string())
        );
        assert_eq!(
            parse_blocklist_line("||static.cloudflareinsights.com^$third-party"),
            Some("static.cloudflareinsights.com".to_string())
        );
        assert_eq!(
            parse_blocklist_line("tracker.example.org"),
            Some("tracker.example.org".to_string())
        );
        assert_eq!(parse_blocklist_line("# comment"), None);
        assert_eq!(parse_blocklist_line("! adblock header"), None);
        assert_eq!(parse_blocklist_line("@@||allowed.example.com^"), None);
        assert_eq!(parse_blocklist_line("0.0.0.0 localhost"), None);
    }

    #[test]
    fn compact_domain_set_lookup_and_dedup() {
        let empty = CompactDomainSet::empty();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(!empty.contains("pornhub.com"));

        let set = CompactDomainSet::from_vec(vec![
            "xvideos.com".to_string(),
            "pornhub.com".to_string(),
            "pornhub.com".to_string(),
            "acscdn.com".to_string(),
            "z.example.org".to_string(),
        ]);
        assert_eq!(set.len(), 4);
        assert!(set.contains("acscdn.com"));
        assert!(set.contains("pornhub.com"));
        assert!(set.contains("xvideos.com"));
        assert!(set.contains("z.example.org"));
        assert!(!set.contains("github.com"));
        assert!(!set.contains("pornhub"));
    }

    #[test]
    fn bundled_trackers_avoid_root_saas_apex_breakage() {
        for risky_apex in [
            "adjust.com",
            "branch.io",
            "app.link",
            "newrelic.com",
            "bugsnag.com",
            "sentry.io",
            "conduit.com",
            "babylon.com",
        ] {
            assert!(
                !TRACKER_DOMAINS.contains(&risky_apex),
                "unexpected apex domain in TRACKER_DOMAINS: {}",
                risky_apex
            );
            assert!(
                !MALWARE_PHISHING_DOMAINS.contains(&risky_apex),
                "unexpected apex domain in MALWARE_PHISHING_DOMAINS: {}",
                risky_apex
            );
        }
    }
}
