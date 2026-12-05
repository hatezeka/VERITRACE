[CmdletBinding()]
param(
    [ValidateSet('Registry','BCBCTI')][string]$Lab = 'Registry',
    [ValidateSet('Validate','Preflight','Status','Probe')][string]$Action = 'Validate'
)
$ErrorActionPreference = 'Stop'
try {
    $root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../..')).Path
    $gitTrust = 'safe.directory=' + $root.Replace('\','/')
    $actual = & git -C $root -c $gitTrust rev-parse --show-toplevel
    if ($LASTEXITCODE -ne 0 -or $actual.Replace('/','\') -ne $root) { throw 'Repository root mismatch.' }
    $branch = & git -C $root -c $gitTrust symbolic-ref --short HEAD
    if ($LASTEXITCODE -ne 0 -or $branch -ne 'feature/veritrace-v0-foundation') { throw 'Unexpected branch.' }
    $folder = if ($Lab -eq 'Registry') { 'registry-lab' } else { 'bcbcti-lab' }
    $project = "veritrace-$folder"
    $compose = Join-Path $root "infrastructure/compellio/$folder/compose.yaml"
    $composeArgs = @('compose','--project-name',$project,'--file',$compose)
    if ($Action -eq 'Validate') {
        $raw = & docker @composeArgs config --no-interpolate --quiet 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'Compose validation failed. No configuration values printed.' }
        Write-Output "$project offline Compose validation passed."
    } elseif ($Action -eq 'Preflight') {
        $os = Get-CimInstance Win32_OperatingSystem
        $free = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root)).AvailableFreeSpace
        $context = & docker context show
        if ($LASTEXITCODE -ne 0) { throw 'Docker context lookup failed.' }
        [Console]::WriteLine("{0} context={1} RAM_GiB={2:F3} disk_GiB={3:F3}", @($project, $context, ($os.FreePhysicalMemory/1MB), ($free/1GB)))
        if ($os.FreePhysicalMemory -lt 5MB -or $free -lt 30GB) { throw 'Host capacity below the P03 planning floor.' }
    } elseif ($Action -eq 'Status') {
        $context = & docker context show
        if ($LASTEXITCODE -ne 0 -or $context -ne 'desktop-linux') { throw 'Unexpected Docker context.' }
        & docker ps --all --filter "label=com.docker.compose.project=$project" --format '{{.Names}} {{.Status}}'
        if ($LASTEXITCODE -ne 0) { throw 'Scoped status check failed.' }
    } else {
        $rpcPort = if ($Lab -eq 'Registry') { 18545 } else { 28545 }
        $reply = Invoke-RestMethod -Uri "http://127.0.0.1:$rpcPort" -Method Post -ContentType application/json -Body '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' -TimeoutSec 5
        if ($reply.error -or $reply.result -ne '0x7a69') { throw 'Local chain identity mismatch.' }
        [pscustomobject]@{Project=$project; RPCChainIdHex=$reply.result}
    }
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}