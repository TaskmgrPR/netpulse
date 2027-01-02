<#
.SYNOPSIS
    LumenVein Shield — Prueba de Estrés DNS Local (127.0.0.1:53)
.DESCRIPTION
    Envía ráfagas paralelas de consultas DNS (UDP/53) estrictamente contra el
    sinkhole local de LumenVein (127.0.0.1) para medir QPS, latencia, estabilidad
    de memoria/UI y backpressure SERVFAIL sin saturar servidores externos.
.EXAMPLE
    .\scripts\stress-test-shield.ps1
    Ejecuta 1,500 consultas mixtas con 64 hilos paralelos.
.EXAMPLE
    .\scripts\stress-test-shield.ps1 -TotalQueries 5000 -Threads 128 -Mode BlockedOnly
    Bomba pura de 5,000 subdominios bloqueados a máxima velocidad.
.EXAMPLE
    .\scripts\stress-test-shield.ps1 -TotalQueries 1500 -Threads 128 -Mode UpstreamFlood
    Prueba el límite de concurrencia upstream (512) y el backpressure SERVFAIL.
#>

[CmdletBinding()]
param(
    [ValidateRange(10, 50000)]
    [int]$TotalQueries = 1500,

    [ValidateRange(1, 256)]
    [int]$Threads = 64,

    [ValidateSet("Mixed", "BlockedOnly", "UpstreamFlood")]
    [string]$Mode = "Mixed",

    [ValidateRange(200, 10000)]
    [int]$TimeoutMs = 2500
)

$ErrorActionPreference = "Stop"
$TargetIp = "127.0.0.1"
$TargetPort = 53

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   LumenVein Shield - Bomba de Dominios / DNS Stress Test " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ("  Objetivo   : {0}:{1} (solo loopback local)" -f $TargetIp, $TargetPort) -ForegroundColor Gray
Write-Host ("  Consultas  : {0}" -f $TotalQueries) -ForegroundColor Gray
Write-Host ("  Hilos      : {0}" -f $Threads) -ForegroundColor Gray
Write-Host ("  Modo       : {0}" -f $Mode) -ForegroundColor Gray
Write-Host ("  Timeout    : {0} ms" -f $TimeoutMs) -ForegroundColor Gray
Write-Host ""

# Función helper para construir un paquete DNS A (RFC 1035)
function Build-DnsQueryPacket {
    param([string]$Domain, [uint16]$TxId)

    $ms = New-Object System.IO.MemoryStream
    # Header (12 bytes): ID, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
    $header = [byte[]]@(
        [byte](($TxId -shr 8) -band 0xFF),
        [byte]($TxId -band 0xFF),
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00
    )
    $ms.Write($header, 0, $header.Length)

    foreach ($label in $Domain.Trim('.').Split('.')) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        $ms.WriteByte([byte]$bytes.Length)
        $ms.Write($bytes, 0, $bytes.Length)
    }
    $ms.WriteByte(0x00) # Fin QNAME
    $tail = [byte[]]@(0x00, 0x01, 0x00, 0x01) # QTYPE=A, QCLASS=IN
    $ms.Write($tail, 0, $tail.Length)

    return $ms.ToArray()
}

# 1. Preflight: comprobar que LumenVein Shield responde en 127.0.0.1:53
Write-Host "[1/3] Verificando que LumenVein Shield este activo en 127.0.0.1:53..." -ForegroundColor Yellow
try {
    $probeClient = New-Object System.Net.Sockets.UdpClient
    $probeClient.Client.ReceiveTimeout = 1500
    $probeClient.Client.SendTimeout = 1500
    $probePacket = Build-DnsQueryPacket -Domain "doubleclick.net" -TxId 0x1337
    [void]$probeClient.Send($probePacket, $probePacket.Length, $TargetIp, $TargetPort)
    $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $reply = $probeClient.Receive([ref]$remoteEp)
    $probeClient.Close()

    if ($reply.Length -ge 12) {
        Write-Host "      OK -> Shield respondio al probe inicial." -ForegroundColor Green
    }
}
catch {
    Write-Host "      ERROR -> No hubo respuesta en 127.0.0.1:53." -ForegroundColor Red
    Write-Host "      Activa LumenVein Shield primero (como Administrador) y vuelve a correr este script." -ForegroundColor Red
    exit 1
}

# 2. Generar lista de dominios de prueba
Write-Host ("[2/3] Generando {0} dominios en modo '{1}'..." -f $TotalQueries, $Mode) -ForegroundColor Yellow

$blockedBases = @(
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "acscdn.com",
    "histats.com",
    "cloudflareinsights.com",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "scorecardresearch.com",
    "hotjar.com",
    "mixpanel.com",
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "xhamster.com",
    "onlyfans.com",
    "chaturbate.com",
    "bet365.com",
    "draftkings.com"
)

$allowedDomains = @(
    "example.com",
    "example.org",
    "example.net",
    "cloudflare.com",
    "github.com",
    "wikipedia.org",
    "mozilla.org",
    "rust-lang.org"
)

$domains = New-Object System.Collections.Generic.List[string]($TotalQueries)

for ($i = 1; $i -le $TotalQueries; $i++) {
    switch ($Mode) {
        "BlockedOnly" {
            $base = $blockedBases[$i % $blockedBases.Count]
            $domains.Add(("burst-{0:D5}.{1}" -f $i, $base))
        }
        "UpstreamFlood" {
            if (($i % 4) -eq 0) {
                $base = $blockedBases[$i % $blockedBases.Count]
                $domains.Add(("flood-{0:D5}.{1}" -f $i, $base))
            }
            else {
                # RFC 2606 .invalid garantiza NXDOMAIN sin trafico innecesario a sitios reales
                $domains.Add(("stress-{0:D5}.lumenvein.invalid" -f $i))
            }
        }
        default {
            # Mixed: 75% bloqueados unicos, 20% permitidos (prueba cache DNS), 5% .invalid (cache miss)
            $bucket = $i % 20
            if ($bucket -lt 15) {
                $base = $blockedBases[$i % $blockedBases.Count]
                $domains.Add(("q-{0:D5}.{1}" -f $i, $base))
            }
            elseif ($bucket -lt 19) {
                $domains.Add($allowedDomains[$i % $allowedDomains.Count])
            }
            else {
                $domains.Add(("miss-{0:D5}.lumenvein.invalid" -f $i))
            }
        }
    }
}

# 3. Disparar ráfaga paralela usando RunspacePool
Write-Host ("[3/3] Lanzando bomba de {0} consultas con {1} hilos simultaneos..." -f $TotalQueries, $Threads) -ForegroundColor Cyan

$workerScript = {
    param(
        [string[]]$Batch,
        [string]$Ip,
        [int]$Port,
        [int]$Timeout,
        [int]$WorkerId
    )

    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = $Timeout
    $udp.Client.SendTimeout = $Timeout
    $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)

    $blocked = 0
    $resolved = 0
    $nxdomain = 0
    $servfail = 0
    $otherRcode = 0
    $timeouts = 0
    $latencies = New-Object System.Collections.Generic.List[double]($Batch.Count)

    $txSeq = ($WorkerId * 1000) -band 0xFFFF

    foreach ($domain in $Batch) {
        $txSeq = ($txSeq + 1) -band 0xFFFF
        if ($txSeq -eq 0) { $txSeq = 1 }

        $ms = New-Object System.IO.MemoryStream
        $header = [byte[]]@(
            [byte](($txSeq -shr 8) -band 0xFF),
            [byte]($txSeq -band 0xFF),
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        )
        $ms.Write($header, 0, $header.Length)
        foreach ($label in $domain.Trim('.').Split('.')) {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
            $ms.WriteByte([byte]$bytes.Length)
            $ms.Write($bytes, 0, $bytes.Length)
        }
        $ms.WriteByte(0x00)
        $tail = [byte[]]@(0x00, 0x01, 0x00, 0x01)
        $ms.Write($tail, 0, $tail.Length)
        $pkt = $ms.ToArray()

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            [void]$udp.Send($pkt, $pkt.Length, $Ip, $Port)
            $resp = $udp.Receive([ref]$remoteEp)
            $sw.Stop()
            $latencies.Add($sw.Elapsed.TotalMilliseconds)

            if ($resp.Length -lt 12) {
                $otherRcode++
                continue
            }

            $rcode = $resp[3] -band 0x0F
            $ancount = ([int]$resp[6] -shl 8) -bor [int]$resp[7]

            if ($rcode -eq 2) {
                $servfail++
            }
            elseif ($rcode -eq 3) {
                $nxdomain++
            }
            elseif ($rcode -eq 0) {
                # Detectar sinkhole 0.0.0.0 en los últimos 4 bytes de la respuesta A
                $isZeroIp = ($ancount -gt 0) -and ($resp.Length -ge 16) -and
                            ($resp[$resp.Length - 4] -eq 0) -and
                            ($resp[$resp.Length - 3] -eq 0) -and
                            ($resp[$resp.Length - 2] -eq 0) -and
                            ($resp[$resp.Length - 1] -eq 0)
                if ($isZeroIp) {
                    $blocked++
                }
                else {
                    $resolved++
                }
            }
            else {
                $otherRcode++
            }
        }
        catch {
            $sw.Stop()
            $timeouts++
        }
    }

    $udp.Close()

    return [PSCustomObject]@{
        Blocked    = $blocked
        Resolved   = $resolved
        NxDomain   = $nxdomain
        ServFail   = $servfail
        OtherRcode = $otherRcode
        Timeouts   = $timeouts
        Latencies  = $latencies.ToArray()
    }
}

# Dividir dominios entre los N hilos
$chunkSize = [int][Math]::Ceiling($domains.Count / [double]$Threads)
$pool = [RunspaceFactory]::CreateRunspacePool(1, $Threads)
$pool.Open()

$jobs = New-Object System.Collections.Generic.List[object]
$totalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

for ($w = 0; $w -lt $Threads; $w++) {
    $start = $w * $chunkSize
    if ($start -ge $domains.Count) { break }
    $len = [Math]::Min($chunkSize, $domains.Count - $start)
    $batch = $domains.GetRange($start, $len).ToArray()

    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($workerScript).AddArgument($batch).AddArgument($TargetIp).AddArgument($TargetPort).AddArgument($TimeoutMs).AddArgument($w + 1)

    $jobs.Add([PSCustomObject]@{
        Pipe   = $ps
        Handle = $ps.BeginInvoke()
    })
}

$sumBlocked = 0
$sumResolved = 0
$sumNxDomain = 0
$sumServFail = 0
$sumOther = 0
$sumTimeouts = 0
$allLatencies = New-Object System.Collections.Generic.List[double]($TotalQueries)

foreach ($job in $jobs) {
    $res = $job.Pipe.EndInvoke($job.Handle)
    $job.Pipe.Dispose()
    if ($res -and $res.Count -gt 0) {
        $r = $res[0]
        $sumBlocked  += $r.Blocked
        $sumResolved += $r.Resolved
        $sumNxDomain += $r.NxDomain
        $sumServFail += $r.ServFail
        $sumOther    += $r.OtherRcode
        $sumTimeouts += $r.Timeouts
        foreach ($lat in $r.Latencies) {
            $allLatencies.Add($lat)
        }
    }
}

$totalStopwatch.Stop()
$pool.Close()
$pool.Dispose()

# Calcular métricas
$elapsedSec = [Math]::Max($totalStopwatch.Elapsed.TotalSeconds, 0.001)
$qps = [Math]::Round($TotalQueries / $elapsedSec, 1)
$answered = $sumBlocked + $sumResolved + $sumNxDomain + $sumServFail + $sumOther
$successPct = [Math]::Round(($answered / [double]$TotalQueries) * 100, 2)

$avgMs = 0.0
$p95Ms = 0.0
$maxMs = 0.0
if ($allLatencies.Count -gt 0) {
    $sorted = $allLatencies.ToArray()
    [Array]::Sort($sorted)
    $sumLat = 0.0
    foreach ($v in $sorted) { $sumLat += $v }
    $avgMs = [Math]::Round($sumLat / $sorted.Count, 2)
    $p95Idx = [Math]::Min($sorted.Count - 1, [int][Math]::Floor($sorted.Count * 0.95))
    $p95Ms = [Math]::Round($sorted[$p95Idx], 2)
    $maxMs = [Math]::Round($sorted[$sorted.Count - 1], 2)
}

Write-Host ""
Write-Host "================ RESULTADO DEL STRESS TEST ================" -ForegroundColor Cyan
Write-Host ("  Tiempo total      : {0:N2} s" -f $elapsedSec) -ForegroundColor White
Write-Host ("  Rendimiento (QPS) : {0} consultas/seg" -f $qps) -ForegroundColor Green
Write-Host ("  Tasa de respuesta : {0}% ({1}/{2})" -f $successPct, $answered, $TotalQueries) -ForegroundColor White
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ("  Bloqueados (0.0.0.0) : {0}" -f $sumBlocked) -ForegroundColor Magenta
Write-Host ("  Resueltos (IP real)  : {0}" -f $sumResolved) -ForegroundColor Green
Write-Host ("  NXDOMAIN             : {0}" -f $sumNxDomain) -ForegroundColor Gray
Write-Host ("  SERVFAIL (backpress) : {0}" -f $sumServFail) -ForegroundColor Yellow
Write-Host ("  Timeouts / Perdidos  : {0}" -f $sumTimeouts) -ForegroundColor $(if ($sumTimeouts -gt 0) { "Red" } else { "Green" })
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ("  Latencia promedio : {0} ms" -f $avgMs) -ForegroundColor White
Write-Host ("  Latencia P95      : {0} ms" -f $p95Ms) -ForegroundColor White
Write-Host ("  Latencia maxima   : {0} ms" -f $maxMs) -ForegroundColor White
Write-Host "===========================================================" -ForegroundColor Cyan

if ($sumTimeouts -eq 0) {
    Write-Host "  VEREDICTO: SUPERADO SIN CAIDAS (0 timeouts)" -ForegroundColor Green
}
elseif ($successPct -ge 98.0) {
    Write-Host "  VEREDICTO: ESTABLE BAJO PRESION (>98% respondido)" -ForegroundColor Yellow
}
else {
    Write-Host "  VEREDICTO: SATURADO — revisar timeouts o elevar hilos gradualmente" -ForegroundColor Red
}
Write-Host ""
