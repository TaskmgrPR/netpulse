import React, { createContext, useContext, useEffect, useState } from "react";

export type Language = "es" | "en";

const STORAGE_KEY = "lumenvein.lang";

const DICTIONARY = {
  es: {
    // Brand & Splash
    tagline: "Private Real-Time Network Map",
    splashSubtitle: "Inicializando motor nativo 100% offline…",
    splashSkip: "Clic para continuar",

    // Sidebar Navigation
    navHome: "Inicio",
    navTopology: "Network Map",
    navWorld: "World GeoIP",
    navApps: "Apps & Firewall",
    navShield: "Escudo Web",
    navLan: "Dispositivos LAN",
    navAlerts: "Alertas",
    navSettings: "Configuración",

    // Home Bento Grid
    homeTitle: "Inicio",
    homeSubtitle: "Resumen en tiempo real de tu red, consumo y protección DNS 100% offline.",
    homeSpeedTitle: "Velocidad de Internet",
    homeDownload: "Descarga",
    homeUpload: "Subida",
    homeShieldTitle: "Escudo Web (Shield)",
    homeShieldActive: "ACTIVO",
    homeShieldInactive: "INACTIVO",
    homeOfflineDomains: "dominios offline",
    homeOpen: "Abrir",
    homeBlockedToday: "Bloqueos Hoy",
    homeDailyReset: "Reinicio diario · 00:00",
    homeActiveConnections: "Conexiones Activas",
    homeActiveApps: "aplicaciones activas",
    homeTopConsumer: "Mayor Consumo",
    homeOfTotalTraffic: "del tráfico actual",
    homeNoTrafficYet: "Sin consumo activo todavía.",
    homeNetworkAndServer: "Red Local & Destino Principal",
    homeInterface: "Interfaz y Gateway",
    homeLocalDns: "DNS Local / Upstream",
    homePrimaryServer: "Servidor Principal (Offline GeoIP)",

    // Sidebar Footer
    minimizeToTray: "Minimizar en tray",
    trayUnavailable: "Tray no disp.",
    trayTooltipUnavailable:
      "Este escritorio no soporta ícono de bandeja (AppIndicator); cerrar (X) saldrá normalmente",
    trayTooltipOn:
      "Al cerrar (X) se minimiza en la bandeja del sistema (clic para desactivar)",
    trayTooltipOff:
      "Al cerrar (X) se cierra la app por completo (clic para minimizar a bandeja)",
    engineLabel: "Motor",
    diagnosticsWarnings: "aviso(s) de diagnóstico",
    simulatorHint: "Simulador activo. Ejecuta la app nativa para telemetría real.",

    // TopBar
    flows: "flujos",
    blockedShort: "bloq.",
    filterAll: "Todos",
    filterActive: "Activos",
    filterRemote: "Externos",
    filterLan: "LAN",
    filterBlocked: "Bloqueados",
    searchPlaceholder: "Filtrar app, IP, país...",
    clearSearch: "Limpiar búsqueda",
    resetCamera: "Centrar mapa",
    resumeTelemetry: "Reanudar telemetría",
    pauseTelemetry: "Pausar telemetría",
    paused: "Pausado",
    live: "En vivo",

    // Settings View
    settingsTitle: "Configuración y Acerca de",
    settingsSubtitle:
      "Personaliza idioma, arranque 3D, bandeja del sistema e información de LumenVein.",
    sectionGeneral: "Preferencias Generales",
    languageLabel: "Idioma de la interfaz",
    languageDesc: "Cambia entre Español e Inglés al instante sin reiniciar la aplicación.",
    splashLabel: "Hero Banner 3D al iniciar",
    splashDesc:
      "Muestra la animación de bienvenida 3D de LumenVein (~1.8s) mientras arranca el motor.",
    splashPreviewBtn: "Ver Splash ahora",
    traySettingLabel: "Minimizar en la bandeja del sistema (Tray)",
    traySettingDesc:
      "Al cerrar la ventana (X), LumenVein sigue monitoreando en segundo plano.",
    sectionAbout: "Información del Programa",
    aboutVersion: "Versión",
    aboutEngine: "Motor activo",
    aboutPrivacy: "Privacidad",
    aboutPrivacyVal: "100% Offline · Cero telemetría saliente",
    aboutLicense: "Licencia",
    aboutAuthor: "Creador",
    githubCardTitle: "Repositorio en GitHub",
    githubCardDesc:
      "Código fuente abierto, releases firmados, auditorías de seguridad e issues.",
    openGithub: "Abrir GitHub",
    coffeeTitle: "Buy Me a Coffee",
    coffeeDesc:
      "¿Te ayuda LumenVein a proteger y entender tu red? Invítame un café para apoyar el proyecto.",
    coffeeBadge: "Próximamente · Listo para configurar",
    coffeeBtn: "Apoyar el proyecto",
    coffeeNotConfiguredToast:
      "Botón Buy Me a Coffee listo — cuando quieras me pasas tu enlace real y lo conecto en 1 segundo.",

    // Toasts
    toastShieldReset: "Contadores del Escudo Web reiniciados a 0.",
    toastTrayOn:
      "Bandeja activada: al cerrar (X) LumenVein seguirá monitoreando en segundo plano.",
    toastTrayOff:
      "Bandeja desactivada: al cerrar (X) LumenVein se cerrará por completo.",
    toastLanDone: (count: number, ms: number) =>
      `Escaneo LAN completado: ${count} dispositivos (${ms} ms).`,
    toastNoActiveSockets:
      "La app no tiene sockets activos en este momento; revisa 'Bloqueadas del Equipo' para quitar su regla.",

    // Secondary / Shield / Common labels
    shieldTitle: "Escudo Web DNS Local (100% Offline)",
    appsTitle: "Aplicaciones y Control de Firewall",
    lanTitle: "Dispositivos en tu Red Local (LAN)",
    alertsTitle: "Alertas de Seguridad y Actividad",
  },
  en: {
    // Brand & Splash
    tagline: "Private Real-Time Network Map",
    splashSubtitle: "Starting 100% offline native engine…",
    splashSkip: "Click to continue",

    // Sidebar Navigation
    navHome: "Home",
    navTopology: "Network Map",
    navWorld: "World GeoIP",
    navApps: "Apps & Firewall",
    navShield: "Web Shield",
    navLan: "LAN Things",
    navAlerts: "Alerts",
    navSettings: "Settings",

    // Home Bento Grid
    homeTitle: "Home",
    homeSubtitle: "Real-time overview of your network throughput, apps, and 100% offline DNS Shield.",
    homeSpeedTitle: "Internet Speed",
    homeDownload: "Download",
    homeUpload: "Upload",
    homeShieldTitle: "Web Shield",
    homeShieldActive: "ACTIVE",
    homeShieldInactive: "INACTIVE",
    homeOfflineDomains: "offline domains",
    homeOpen: "Open",
    homeBlockedToday: "Blocked Today",
    homeDailyReset: "Resets daily · 00:00",
    homeActiveConnections: "Active Connections",
    homeActiveApps: "active apps",
    homeTopConsumer: "Top Consumer",
    homeOfTotalTraffic: "of current traffic",
    homeNoTrafficYet: "No active traffic yet.",
    homeNetworkAndServer: "Local Network & Top Destination",
    homeInterface: "Interface & Gateway",
    homeLocalDns: "Local / Upstream DNS",
    homePrimaryServer: "Primary Server (Offline GeoIP)",

    // Sidebar Footer
    minimizeToTray: "Minimize to tray",
    trayUnavailable: "Tray unavail.",
    trayTooltipUnavailable:
      "This desktop environment does not expose a System Tray host; closing (X) will exit normally",
    trayTooltipOn:
      "Closing (X) minimizes to the system tray (click to disable)",
    trayTooltipOff:
      "Closing (X) exits the app completely (click to minimize to tray)",
    engineLabel: "Engine",
    diagnosticsWarnings: "diagnostic warning(s)",
    simulatorHint: "Simulator active. Launch the native desktop app for live telemetry.",

    // TopBar
    flows: "flows",
    blockedShort: "blocked",
    filterAll: "All",
    filterActive: "Active",
    filterRemote: "External",
    filterLan: "LAN",
    filterBlocked: "Blocked",
    searchPlaceholder: "Filter app, IP, country...",
    clearSearch: "Clear search",
    resetCamera: "Center map",
    resumeTelemetry: "Resume telemetry",
    pauseTelemetry: "Pause telemetry",
    paused: "Paused",
    live: "Live",

    // Settings View
    settingsTitle: "Settings & About",
    settingsSubtitle:
      "Customize language, 3D startup banner, system tray behavior, and LumenVein details.",
    sectionGeneral: "General Preferences",
    languageLabel: "Interface language",
    languageDesc: "Switch between English and Spanish instantly without restarting.",
    splashLabel: "3D Hero Banner on startup",
    splashDesc:
      "Display the animated 3D LumenVein welcome screen (~1.8s) while the engine boots.",
    splashPreviewBtn: "Preview Splash",
    traySettingLabel: "Minimize to System Tray",
    traySettingDesc:
      "When closing the window (X), LumenVein keeps monitoring quietly in the background.",
    sectionAbout: "About LumenVein",
    aboutVersion: "Version",
    aboutEngine: "Active Engine",
    aboutPrivacy: "Privacy",
    aboutPrivacyVal: "100% Offline · Zero outbound telemetry",
    aboutLicense: "License",
    aboutAuthor: "Author",
    githubCardTitle: "GitHub Repository",
    githubCardDesc:
      "Open-source code, cross-platform installers, security audits, and issue tracker.",
    openGithub: "Open GitHub",
    coffeeTitle: "Buy Me a Coffee",
    coffeeDesc:
      "Find LumenVein helpful for monitoring and protecting your network? Support independent development.",
    coffeeBadge: "Coming soon · Ready to configure",
    coffeeBtn: "Support project",
    coffeeNotConfiguredToast:
      "Buy Me a Coffee button is ready — share your link anytime to wire it up.",

    // Toasts
    toastShieldReset: "Web Shield counters reset to 0.",
    toastTrayOn:
      "System Tray enabled: closing (X) will keep LumenVein running in the background.",
    toastTrayOff:
      "System Tray disabled: closing (X) will exit LumenVein completely.",
    toastLanDone: (count: number, ms: number) =>
      `LAN scan complete: ${count} device(s) found (${ms} ms).`,
    toastNoActiveSockets:
      "This app has no active sockets right now; open 'OS Blocked Rules' to remove its firewall rule.",

    // Secondary / Shield / Common labels
    shieldTitle: "Local DNS Web Shield (100% Offline)",
    appsTitle: "Applications & Firewall Control",
    lanTitle: "Local Network Devices (LAN)",
    alertsTitle: "Security & Activity Alerts",
  },
} as const;

export type Translations = (typeof DICTIONARY)["es"] | (typeof DICTIONARY)["en"];

interface I18nContextValue {
  lang: Language;
  setLang: (lang: Language) => void;
  t: Translations;
}

const I18nContext = createContext<I18nContextValue>({
  lang: "es",
  setLang: () => {},
  t: DICTIONARY.es,
});

function detectInitialLanguage(): Language {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "es" || saved === "en") return saved;
    const nav = (navigator.language || "es").toLowerCase();
    return nav.startsWith("en") ? "en" : "es";
  } catch {
    return "es";
  }
}

export const LanguageProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Language>(detectInitialLanguage);

  const setLang = (next: Language) => {
    setLangState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
      document.documentElement.lang = next;
    } catch {
      // ignore storage quota errors
    }
  };

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  return React.createElement(
    I18nContext.Provider,
    { value: { lang, setLang, t: DICTIONARY[lang] } },
    children
  );
};

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
