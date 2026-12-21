#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Provision or rotate a per-caller Bearer token file for llm-keygate on Windows.
.DESCRIPTION
  Companion to scripts/windows/install.ps1 and scripts/windows/set-key.ps1.
  Validates caller identifier, target Windows account SID (refusing broad and
  privileged SIDs as well as the service account itself), and caller directory
  path chain (reparse points, trusted owner SIDs, and untrusted write ACEs).
  Generates a 256-bit CSPRNG hex token, locks ACLs with locale-independent SIDs
  (traverse-only directory ACE, read-only token ACE), and installs atomically
  without ever printing token material.
  Requires elevated Administrator PowerShell.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Caller,
    [Parameter(Mandatory = $true)]
    [string]$Account,
    [string]$CallerDir = '',
    [switch]$Rotate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'llm-keygate'
$ServiceAccount = "NT SERVICE\$ServiceName"
$ProgramDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
$DataDir = Join-Path $ProgramDataRoot 'llm-keygate'
$DefaultCallerDir = Join-Path $DataDir 'callers'
$DefaultCallerDirNorm = [System.IO.Path]::GetFullPath($DefaultCallerDir).TrimEnd('\', '/')
$CallerDir = if ($CallerDir) { $CallerDir } else { $DefaultCallerDirNorm }

$SystemDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if ([string]::IsNullOrWhiteSpace($SystemDir)) {
    throw 'STOP: Could not resolve Windows System directory.'
}
$IcaclsExe = Join-Path $SystemDir 'icacls.exe'
if (-not (Test-Path -LiteralPath $IcaclsExe -PathType Leaf)) {
    throw "STOP: Missing system binary: $IcaclsExe"
}

$TrustedOwnerSids = @(
    'S-1-5-32-544', # Administrators
    'S-1-5-18',     # SYSTEM
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)

$TrustedWriteSids = $TrustedOwnerSids

$BlockedCallerSids = @(
    'S-1-1-0',      # Everyone
    'S-1-5-11',     # Authenticated Users
    'S-1-5-32-545', # Users
    'S-1-5-32-544', # Administrators
    'S-1-5-32-546', # Guests
    'S-1-5-7',      # Anonymous
    'S-1-5-4',      # Interactive
    'S-1-5-18',     # SYSTEM
    'S-1-5-19',     # LocalService
    'S-1-5-20',     # NetworkService
    'S-1-5-14',     # Remote Interactive
    'S-1-5-9'       # Enterprise Domain Controllers
)

# GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER
$WriteAccessMask = (
    [int64]0x40000000 -bor
    [int64]0x10000000 -bor
    [int64]0x00000002 -bor
    [int64]0x00000004 -bor
    [int64]0x00000040 -bor
    [int64]0x00010000 -bor
    [int64]0x00040000 -bor
    [int64]0x00080000
)

# GENERIC_READ | GENERIC_ALL | FILE_LIST_DIRECTORY (FILE_READ_DATA) | FILE_READ_EA
$ReadListAccessMask = (
    [int64]0x80000000 -bor
    [int64]0x10000000 -bor
    [int64]0x00000001 -bor
    [int64]0x00000008
)

function Assert-PrintableAscii {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )

    foreach ($ch in $Value.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -lt 32 -or $code -ge 127) {
            throw "STOP: $Label must contain printable ASCII characters only (no control or non-ASCII characters)."
        }
    }
}

function Get-PathChain {
    param([Parameter(Mandatory = $true)][string]$Path)

    $chain = @()
    $cur = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrEmpty($cur)) {
        $chain += $cur
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or [string]::Equals($parent, $cur, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $cur = $parent
    }
    return $chain
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "STOP: Reparse point or symlink refused: $Path"
    }
}

function Assert-TrustedOwnerSid {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedOwnerSids -notcontains $ownerSid) {
        throw "STOP: Untrusted owner SID ($ownerSid) for $Path"
    }
}

function Assert-NoUntrustedWriteAce {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {
            continue
        }
        $rightsVal = [int64]($rule.FileSystemRights.value__)
        if (($rightsVal -band $WriteAccessMask) -eq 0) {
            continue
        }
        $sid = try {
            $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            $rule.IdentityReference.Value
        }
        if ($TrustedWriteSids -notcontains $sid) {
            throw "STOP: Untrusted write ACE for SID ($sid) on $Path"
        }
    }
}

function Assert-CallerDirNoUntrustedReadOrInheritAce {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $acl.AreAccessRulesProtected) {
        throw "STOP: Caller directory inheritance is not disabled (/inheritance:r required): $Path"
    }
    $inheritMask = (
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
    )
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = try {
            $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            $rule.IdentityReference.Value
        }
        if ($TrustedOwnerSids -contains $sid) {
            continue
        }
        if (($rule.InheritanceFlags -band $inheritMask) -ne 0) {
            throw "STOP: Untrusted inheriting ACE for SID ($sid) on caller directory $Path"
        }
        $rightsVal = [int64]($rule.FileSystemRights.value__)
        if (($rightsVal -band $ReadListAccessMask) -ne 0) {
            throw "STOP: Untrusted read/list ACE for SID ($sid) on caller directory $Path"
        }
    }
}

function Assert-CallerDirChainSafe {
    param([Parameter(Mandatory = $true)][string]$Path)

    $chain = Get-PathChain -Path $Path
    for ($idx = 0; $idx -lt $chain.Count; $idx++) {
        $comp = $chain[$idx]
        if (-not (Test-Path -LiteralPath $comp)) {
            continue
        }
        Assert-NoReparsePoint -Path $comp
        $root = [System.IO.Path]::GetPathRoot($comp)
        $isRoot = [string]::Equals($comp, $root, [System.StringComparison]::OrdinalIgnoreCase)
        if ($idx -gt 0 -and $isRoot) {
            continue
        }
        Assert-TrustedOwnerSid -Path $comp
        Assert-NoUntrustedWriteAce -Path $comp
    }
}

function Invoke-IcaclsChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & $IcaclsExe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: $IcaclsExe failed (exit $LASTEXITCODE)."
    }
}

# 1. Validate caller identifier (check printable ASCII before regex; do not echo untrusted value)
if ([string]::IsNullOrEmpty($Caller)) {
    throw 'STOP: -Caller must be non-empty.'
}
Assert-PrintableAscii -Value $Caller -Label '-Caller'
if (-not [System.Text.RegularExpressions.Regex]::IsMatch($Caller, '\A[a-z0-9][a-z0-9._-]{0,63}\z') `
    -or $Caller.Contains('..')) {
    throw "STOP: Invalid -Caller value (must match ^[a-z0-9][a-z0-9._-]{0,63}$ without '..')."
}

# 2. Validate caller Windows account and resolve SID
if ([string]::IsNullOrEmpty($Account) -or $Account -ne $Account.Trim()) {
    throw 'STOP: -Account must be non-empty without leading or trailing whitespace.'
}
Assert-PrintableAscii -Value $Account -Label '-Account'
if ($Account -ieq $ServiceAccount) {
    throw "STOP: Refusing service account '$ServiceAccount' as caller identity."
}

$callerSid = try {
    (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
catch {
    throw "STOP: Could not resolve Windows account '$Account' to a SID."
}

if ($BlockedCallerSids -contains $callerSid) {
    throw "STOP: Refusing broad or privileged SID ($callerSid) for -Account '$Account'."
}

if ([System.Text.RegularExpressions.Regex]::IsMatch($callerSid, '\AS-1-5-21-\d+-\d+-\d+-(512|513|514|515|519)\z')) {
    throw "STOP: Refusing broad or privileged domain SID ($callerSid) for -Account '$Account'."
}

$serviceSid = try {
    (New-Object System.Security.Principal.NTAccount($ServiceAccount)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
catch {
    $null
}
if ($null -ne $serviceSid -and $callerSid -eq $serviceSid) {
    throw "STOP: Refusing service account SID ($serviceSid) as caller identity."
}

# 3. Validate caller directory path
if ([string]::IsNullOrEmpty($CallerDir) -or $CallerDir -ne $CallerDir.Trim()) {
    throw 'STOP: -CallerDir must be non-empty without leading or trailing whitespace.'
}
Assert-PrintableAscii -Value $CallerDir -Label '-CallerDir'
if ($CallerDir.Contains('..')) {
    throw "STOP: -CallerDir must not contain '..': $CallerDir"
}
if ($CallerDir.StartsWith('\\') -or $CallerDir.StartsWith('//')) {
    throw "STOP: UNC or device paths are refused for -CallerDir: $CallerDir"
}
if (-not [System.IO.Path]::IsPathRooted($CallerDir)) {
    throw "STOP: -CallerDir must be an absolute rooted path: $CallerDir"
}

$fullCallerDir = [System.IO.Path]::GetFullPath($CallerDir).TrimEnd('\', '/')
if ($fullCallerDir -ne $CallerDir) {
    throw "STOP: -CallerDir must be normalized (no trailing slash or '.' segments): $CallerDir"
}

$pathRoot = [System.IO.Path]::GetPathRoot($CallerDir)
$callerDirLower = $CallerDir.ToLowerInvariant()
if ([string]::Equals($CallerDir, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase) `
    -or [string]::Equals($CallerDir, $pathRoot.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "STOP: Refusing drive root for -CallerDir: $CallerDir"
}

$blockedDirCandidates = @(
    'C:\Windows',
    'C:\ProgramData',
    'C:\Program Files',
    'C:\Program Files (x86)',
    'C:\Users'
)
if ($env:SystemRoot) { $blockedDirCandidates += $env:SystemRoot }
if ($env:TEMP) { $blockedDirCandidates += $env:TEMP }
if ($env:TMP) { $blockedDirCandidates += $env:TMP }

foreach ($cand in $blockedDirCandidates) {
    if ([string]::IsNullOrWhiteSpace($cand)) {
        continue
    }
    $candNorm = [System.IO.Path]::GetFullPath($cand).TrimEnd('\', '/').ToLowerInvariant()
    if ($callerDirLower -eq $candNorm) {
        throw "STOP: Refusing system or temp directory for -CallerDir: $CallerDir"
    }
}

# 4. Verify existing ancestor chain and lock caller directory (traverse-only, no inheritance)
Assert-CallerDirChainSafe -Path $CallerDir

if (-not (Test-Path -LiteralPath $CallerDir)) {
    New-Item -ItemType Directory -Path $CallerDir -Force | Out-Null
    Assert-NoReparsePoint -Path $CallerDir
    Invoke-IcaclsChecked -Arguments @(
        $CallerDir,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:F',
        '*S-1-5-32-544:F',
        "${ServiceAccount}:(X)"
    )
}
else {
    if (-not (Test-Path -LiteralPath $CallerDir -PathType Container)) {
        throw "STOP: -CallerDir exists and is not a directory: $CallerDir"
    }
    Assert-NoReparsePoint -Path $CallerDir
    Assert-TrustedOwnerSid -Path $CallerDir
    Assert-NoUntrustedWriteAce -Path $CallerDir
    Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir
}

# Non-destructive traverse-only ACE for this caller (preserves sibling caller ACEs)
Invoke-IcaclsChecked -Arguments @(
    $CallerDir,
    '/grant',
    "*${callerSid}:(X)"
)

# 5. Validate target token path
$TokenFile = "$Caller.token"
$TokenPath = Join-Path $CallerDir $TokenFile

if (Test-Path -LiteralPath $TokenPath -PathType Container) {
    throw "STOP: Token path exists and is a directory: $TokenPath"
}
if ((Test-Path -LiteralPath $TokenPath) -and -not $Rotate) {
    throw "STOP: Token already exists at $TokenPath (pass -Rotate to replace)."
}
if (Test-Path -LiteralPath $TokenPath) {
    Assert-NoReparsePoint -Path $TokenPath
    Assert-TrustedOwnerSid -Path $TokenPath
}

# 6. Re-verify directory chain and ACLs, generate 256-bit CSPRNG token, lock ACLs, and install atomically
Assert-CallerDirChainSafe -Path $CallerDir
Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir

$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$tokenHex = $null
$tmpPath = Join-Path $CallerDir (".tmp.{0}" -f [System.Guid]::NewGuid().ToString('N'))
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    $rng.GetBytes($bytes)
    $tokenHex = [System.BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
    [System.IO.File]::WriteAllText($tmpPath, "$tokenHex`n", $utf8NoBom)

    Invoke-IcaclsChecked -Arguments @(
        $tmpPath,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:F',
        '*S-1-5-32-544:F',
        "${ServiceAccount}:R",
        "*${callerSid}:R"
    )

    if (Test-Path -LiteralPath $TokenPath -PathType Container) {
        throw "STOP: Token path exists and is a directory: $TokenPath"
    }

    if (Test-Path -LiteralPath $TokenPath) {
        Assert-NoReparsePoint -Path $TokenPath
        Assert-TrustedOwnerSid -Path $TokenPath
        Invoke-IcaclsChecked -Arguments @(
            $TokenPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R",
            "*${callerSid}:R"
        )
        [System.IO.File]::Replace($tmpPath, $TokenPath, [NullString]::Value)
        Invoke-IcaclsChecked -Arguments @(
            $TokenPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R",
            "*${callerSid}:R"
        )
    }
    else {
        [System.IO.File]::Move($tmpPath, $TokenPath)
    }
    $tmpPath = ''
}
finally {
    [Array]::Clear($bytes, 0, $bytes.Length)
    $tokenHex = $null
    if ($null -ne $rng) {
        $rng.Dispose()
    }
    if ($tmpPath -ne '' -and (Test-Path -LiteralPath $tmpPath)) {
        Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
    }
}

if ([string]::Equals($CallerDir, $DefaultCallerDirNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
    $routeTokenRef = $TokenFile
}
else {
    $routeTokenRef = $TokenPath.Replace('\', '\\')
}

Write-Output "Provisioned caller token: $TokenPath (locked to SYSTEM, Administrators, ${ServiceAccount}:R, *${callerSid}:R)"
Write-Output 'Add this field to the target route in routes.json:'
Write-Output "  `"caller_token_file`": `"$routeTokenRef`""
Write-Output 'Restart the llm-keygate service to apply routes.json changes.'
