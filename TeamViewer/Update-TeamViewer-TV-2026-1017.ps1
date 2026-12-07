#Requires -Version 5.1
<#
.SYNOPSIS
    Updates an existing TeamViewer 15 Full Client or Host to 15.84.7 or later (bulletin TV-2026-1017).
    TeamViewer Bulletin: https://www.teamviewer.com/en-us/resources/trust-center/security-bulletins/tv-2026-1017/
.DESCRIPTION
    Updates TeamViewer only where it is already installed. It never installs TeamViewer on a device
    that lacks it, and never touches versions before 15 (8/10/12/13/14 need a person to decide).

    Steps:
      1. Reads the installed TeamViewer from the 64-bit and 32-bit Uninstall registry keys.
      2. Exits 0 without changes if TeamViewer is absent or already 15.84.7 or later.
      3. Exits 1 without changes if there is more than one TeamViewer entry, the version is below 15,
         or the install was deployed by MSI (an EXE upgrade over an MSI install can leave two
         registrations; update those with the matching MSI instead).
      4. Downloads the matching installer (Full or Host, 32- or 64-bit, matching what is installed)
         from download.teamviewer.com.
      5. Refuses to run it unless the Authenticode signature is valid, the signer is TeamViewer, and
         the file's product version is 15.84.7 or later.
      6. Runs it silently (/S), then reads the registry again and fails unless the installed version
         is now 15.84.7 or later.

    The update restarts the TeamViewer service, so any open TeamViewer session on the device drops.
.NOTES
    Context: Runs as SYSTEM via RMM (NinjaOne)
    Date:    2026-12-07
    Exit codes: 0 = updated, already current, or not installed; 1 = skipped for manual handling or failed.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$MinimumVersion = [version]'15.84.7'
$WorkFolder     = Join-Path -Path $env:ProgramData -ChildPath 'TV-2026-1017'
$InstallerUrls  = @{
    'Full-x64' = 'https://download.teamviewer.com/download/TeamViewer_Setup_x64.exe'
    'Full-x86' = 'https://download.teamviewer.com/download/TeamViewer_Setup.exe'
    'Host-x64' = 'https://download.teamviewer.com/download/TeamViewer_Host_Setup_x64.exe'
    'Host-x86' = 'https://download.teamviewer.com/download/TeamViewer_Host_Setup.exe'
}

function Write-Log {
    param([string]$Message)
    Write-Output "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$env:NINJA_ORGANIZATION_NAME] [$env:COMPUTERNAME] $Message"
}

function ConvertTo-Version {
    # TeamViewer versions are dotted numbers, sometimes with a fourth part ("15.84.7.0").
    param([string]$Text)
    if ($Text -match '^\s*(\d+(\.\d+){1,3})') { return [version]$Matches[1] }
    return $null
}

function Get-TeamViewerInstall {
    $Keys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             Is32Bit = $false }
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Is32Bit = $true }
    )
    foreach ($Key in $Keys) {
        Get-ItemProperty -Path $Key.Path -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match '^TeamViewer' -and $_.DisplayName -notmatch 'Uninstaller' } |
            ForEach-Object {
                [pscustomobject]@{
                    DisplayName      = $_.DisplayName
                    DisplayVersion   = $_.DisplayVersion
                    Version          = ConvertTo-Version -Text $_.DisplayVersion
                    IsMsi            = ($_.WindowsInstaller -eq 1)
                    Is32Bit          = $Key.Is32Bit
                    IsHost           = ($_.DisplayName -match 'Host')
                }
            }
    }
}

# --- Context check -----------------------------------------------------------
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($CurrentUser -notmatch '\\SYSTEM$' -and $CurrentUser -ne 'NT AUTHORITY\SYSTEM') {
    Write-Error "This script must run as SYSTEM, not '$CurrentUser'. Change the execution context in NinjaOne."
    exit 1
}

# --- Decide whether this device needs the update ------------------------------
try {
    $Installs = @(Get-TeamViewerInstall)
}
catch {
    Write-Error "Could not read the Uninstall registry keys: $($_.Exception.Message)"
    exit 1
}

if ($Installs.Count -eq 0) {
    Write-Log 'TeamViewer is not installed. Nothing to do.'
    exit 0
}
foreach ($Install in $Installs) {
    Write-Log "Found: $($Install.DisplayName) $($Install.DisplayVersion) (32-bit registration: $($Install.Is32Bit), MSI: $($Install.IsMsi))"
}
if ($Installs.Count -gt 1) {
    Write-Error 'More than one TeamViewer installation is registered. Handle this device manually.'
    exit 1
}

$Install = $Installs[0]
if ($null -eq $Install.Version) {
    Write-Error "Could not read the installed version ('$($Install.DisplayVersion)'). Handle this device manually."
    exit 1
}
if ($Install.Version -ge $MinimumVersion) {
    Write-Log "Already at $($Install.Version), which is $MinimumVersion or later. Nothing to do."
    exit 0
}
if ($Install.Version.Major -lt 15) {
    Write-Error "Version $($Install.Version) is older than TeamViewer 15. This script does not upgrade across major versions; handle this device manually."
    exit 1
}
if ($Install.IsMsi) {
    Write-Error 'TeamViewer was deployed by MSI. Update it with the matching TeamViewer MSI instead of this script.'
    exit 1
}

$Edition      = if ($Install.IsHost) { 'Host' } else { 'Full' }
$Architecture = if ($Install.Is32Bit) { 'x86' } else { 'x64' }
$InstallerKey = "$Edition-$Architecture"
$Url          = $InstallerUrls[$InstallerKey]
# A per-run subfolder, so two runs on one device can never write the same file (BRAD-PC, 2026-12-07).
$RunFolder     = Join-Path -Path $WorkFolder -ChildPath ([guid]::NewGuid().ToString('N'))
$InstallerPath = Join-Path -Path $RunFolder -ChildPath ([System.IO.Path]::GetFileName($Url))
$InstallerTimeoutMinutes = 10
$MutexHeld     = $false
$Mutex         = New-Object -TypeName System.Threading.Mutex -ArgumentList $false, 'Global\TV-2026-1017-TeamViewerUpdate'

# --- Download, verify, install, verify -----------------------------------------
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # Only one copy of this script may install at a time on a device.
    try {
        $MutexHeld = $Mutex.WaitOne(0)
    }
    catch [System.Threading.AbandonedMutexException] {
        $MutexHeld = $true
    }
    if (-not $MutexHeld) {
        throw 'Another run of this script is already in progress on this device. Not starting a second one.'
    }

    New-Item -Path $RunFolder -ItemType Directory -Force | Out-Null

    Write-Log "Downloading $InstallerKey installer from $Url"
    $WebClient = New-Object -TypeName System.Net.WebClient
    try {
        $WebClient.DownloadFile($Url, $InstallerPath)
    }
    finally {
        $WebClient.Dispose()
    }

    $Signature = Get-AuthenticodeSignature -FilePath $InstallerPath
    if ($Signature.Status -ne 'Valid') {
        throw "The installer signature is not valid (status: $($Signature.Status)). Not running it."
    }
    if ($Signature.SignerCertificate.Subject -notmatch 'O=TeamViewer') {
        throw "The installer is signed by '$($Signature.SignerCertificate.Subject)', not TeamViewer. Not running it."
    }
    Write-Log "Signature valid: $($Signature.SignerCertificate.Subject)"

    # TeamViewer's setup EXEs tag their version strings with an unusual language/codepage (0000/0904),
    # so Windows returns ProductVersion and FileVersion as blank. The numeric VS_FIXEDFILEINFO block
    # (ProductMajorPart etc.) is read directly and carries 15.84.7.0 (checked on all four installers
    # 2026-12-07). Use the string if Windows can read it, otherwise the numeric block.
    $VersionInfo = (Get-Item -Path $InstallerPath).VersionInfo
    $DownloadedVersion = ConvertTo-Version -Text $VersionInfo.ProductVersion
    if ($null -eq $DownloadedVersion -and $VersionInfo.ProductMajorPart -gt 0) {
        $DownloadedVersion = New-Object -TypeName System.Version -ArgumentList $VersionInfo.ProductMajorPart, $VersionInfo.ProductMinorPart, $VersionInfo.ProductBuildPart, $VersionInfo.ProductPrivatePart
    }
    if ($null -eq $DownloadedVersion -or $DownloadedVersion -lt $MinimumVersion) {
        throw "The downloaded installer is version '$DownloadedVersion', not $MinimumVersion or later. The download site may not have the fix yet. Not running it."
    }
    Write-Log "Installer version $DownloadedVersion. Running silent install."

    $Process = Start-Process -FilePath $InstallerPath -ArgumentList '/S' -PassThru
    $null = $Process.Handle  # cache the handle so ExitCode is readable after exit (PS 5.1 quirk)
    if (-not $Process.WaitForExit($InstallerTimeoutMinutes * 60 * 1000)) {
        try { $Process.Kill() } catch { }
        throw "The installer did not finish within $InstallerTimeoutMinutes minutes and was stopped. Check the device; TeamViewer may be partly updated."
    }
    if ($Process.ExitCode -ne 0) {
        throw "The installer exited with code $($Process.ExitCode)."
    }

    # The registry can lag the installer's exit by a few seconds.
    $NewVersion = $null
    for ($Attempt = 1; $Attempt -le 12; $Attempt++) {
        $After = @(Get-TeamViewerInstall)
        if ($After.Count -eq 1 -and $null -ne $After[0].Version -and $After[0].Version -ge $MinimumVersion) {
            $NewVersion = $After[0].Version
            break
        }
        Start-Sleep -Seconds 5
    }
    if ($null -eq $NewVersion) {
        $Seen = ($After | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join '; '
        throw "The installer finished, but the registry shows '$Seen' instead of $MinimumVersion or later."
    }

    Write-Log "Updated TeamViewer from $($Install.Version) to $NewVersion."
    exit 0
}
catch {
    # Include inner exceptions: WebClient's own message ("An exception occurred during a
    # WebClient request") hides the real cause, such as a locked file or a TLS/proxy failure.
    $Messages = @()
    $Current = $_.Exception
    while ($null -ne $Current) {
        $Messages += $Current.Message
        $Current = $Current.InnerException
    }
    Write-Error "TeamViewer update failed: $($Messages -join ' -> ')"
    exit 1
}
finally {
    if (Test-Path -Path $RunFolder) {
        Remove-Item -Path $RunFolder -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($MutexHeld) {
        $Mutex.ReleaseMutex()
    }
    $Mutex.Dispose()
}
