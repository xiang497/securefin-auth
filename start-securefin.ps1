param([switch]$CreateAdmin)

$ErrorActionPreference = 'Stop'
$server = $null
$serverStarted = $false

try {
    Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
    Set-Location -LiteralPath $PSScriptRoot
    $node = Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source
    if (-not $node) {
        $bundledNode = Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
        if (Test-Path -LiteralPath $bundledNode -PathType Leaf) { $node = $bundledNode }
    }
    if (-not $node) { throw 'Node.js was not found. SecureFin requires Node.js 24.8 or newer in the 24.x line.' }
    $version = [version]((& $node -p 'process.versions.node').Trim())
    if ($version.Major -ne 24 -or $version.Minor -lt 8) {
        throw 'SecureFin requires Node.js 24.8 or newer in the 24.x line.'
    }

    $dataPath = Join-Path $PSScriptRoot 'data'
    $null = New-Item -ItemType Directory -Path $dataPath -Force
    $keyPath = Join-Path $dataPath 'launcher-master.dpapi'
    $dbPath = Join-Path $dataPath 'securefin-launcher.sqlite'
    if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
        if (Test-Path -LiteralPath $dbPath) {
            throw 'The demo database exists but its launcher key is missing. Restore data\launcher-master.dpapi before starting.'
        }
        $key = & $node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
        if ($LASTEXITCODE -ne 0 -or $key -cnotmatch '^[a-f0-9]{64}$') { throw 'Could not generate a demo key.' }
        $protectedKey = ConvertFrom-SecureString (ConvertTo-SecureString $key -AsPlainText -Force)
        $stream = [IO.File]::Open($keyPath, [IO.FileMode]::CreateNew)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($protectedKey)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    }

    $secureKey = ConvertTo-SecureString (Get-Content -LiteralPath $keyPath -Raw)
    $env:SECUREFIN_MASTER_KEY = [System.Net.NetworkCredential]::new('', $secureKey).Password
    $env:SECUREFIN_DB = $dbPath
    $env:SECUREFIN_HTTP_DEMO = '1'

    if ($CreateAdmin) {
        $email = (Read-Host 'Administrator email (example: admin@example.test)').Trim()
        if (-not $email) { throw 'Enter an administrator email address.' }
        $passphrase = Read-Host 'Choose a passphrase (at least 15 characters)' -AsSecureString
        $OutputEncoding = [Text.UTF8Encoding]::new($false)
        try {
            [System.Net.NetworkCredential]::new('', $passphrase).Password |
                & $node admin.js create $email
            exit $LASTEXITCODE
        } finally { $passphrase.Dispose() }
    }

    $port = 8080
    if ($env:SECUREFIN_PORT -and (
        -not [int]::TryParse($env:SECUREFIN_PORT, [ref]$port) -or $port -lt 1 -or $port -gt 65535
    )) { throw 'SECUREFIN_PORT must be an integer from 1 to 65535.' }

    $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $port)
    $probe.ExclusiveAddressUse = $true
    try {
        $probe.Start()
    } catch [Net.Sockets.SocketException] {
        if ($_.Exception.SocketErrorCode -notin @('AddressAlreadyInUse', 'AccessDenied')) { throw }
        $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $probe.Start()
        $port = $probe.LocalEndpoint.Port
        Write-Host "The requested port is unavailable. Using port $port."
    } finally {
        $probe.Stop()
    }
    $env:SECUREFIN_PORT = [string]$port

    $server = [Diagnostics.Process]::new()
    $server.StartInfo.FileName = $node
    $server.StartInfo.Arguments = 'server.js'
    $server.StartInfo.WorkingDirectory = $PSScriptRoot
    $server.StartInfo.UseShellExecute = $false
    $server.StartInfo.RedirectStandardOutput = $true
    $serverStarted = $server.Start()

    $firstLine = $server.StandardOutput.ReadLine()
    if ($firstLine -notmatch '^SecureFin listening at (http://127\.0\.0\.1:\d+)$') {
        throw 'SecureFin could not start. Check the error above and try launching again.'
    }
    Write-Host $firstLine
    Write-Host 'Keep this window open while using SecureFin. Press Ctrl+C to stop.'
    try { Start-Process $Matches[1] } catch { Write-Host 'Open the address above in your browser.' }
    while (($line = $server.StandardOutput.ReadLine()) -ne $null) { Write-Host $line }
    $server.WaitForExit()
    exit $server.ExitCode
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($server) {
        if ($serverStarted -and -not $server.HasExited) { $server.Kill() }
        $server.Dispose()
    }
}
