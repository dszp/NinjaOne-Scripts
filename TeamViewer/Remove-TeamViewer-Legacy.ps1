#Requires -Version 5.1
<#
.SYNOPSIS
    Silently uninstalls TeamViewer where NinjaOne's built-in Uninstall action reports "does not support quiet uninstalls".
.DESCRIPTION
    NinjaOne's Uninstall action uses the QuietUninstallString registry value, which old TeamViewer
    versions (8, 10, 12) never wrote. TeamViewer's own uninstall.exe accepts /S regardless, and an
    MSI-based install accepts msiexec /x /qn.

    By default this removes only TeamViewer older than 15, so it cannot remove a current client by
    mistake. Set the "Include Version 15" checkbox (pass IncludeVersion15 parameter as "true") to 
    remove 15.x as well.

    The NSIS uninstaller copies itself to a temp folder and returns before it finishes, so the
    script waits until the registry entry disappears (up to 3 minutes) instead of trusting the
    exit of the process it started.

    TeamViewer Bulletin: https://www.teamviewer.com/en-us/resources/trust-center/security-bulletins/tv-2026-1017/
.NOTES
    Context: Runs as SYSTEM via RMM (NinjaOne)
    Date:    2026-12-07
    Script variable (optional): Include Version 15 (Checkbox) -> $env:includeVersion15
    Exit codes: 0 = removed or nothing to remove; 1 = failed or left in place.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$IncludeVersion15 = ($env:includeVersion15 -eq 'true')

function Write-Log {
    param([string]$Message)
    Write-Output "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$env:NINJA_ORGANIZATION_NAME] [$env:COMPUTERNAME] $Message"
}

function Get-TeamViewerEntry {
    $Paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty -Path $Paths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match '^TeamViewer' -and $_.DisplayName -notmatch 'Uninstaller' }
}

function Get-MajorVersion {
    param([string]$Text)
    if ($Text -match '^\s*(\d+)\.') { return [int]$Matches[1] }
    return $null
}

$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($CurrentUser -notmatch '\\SYSTEM$' -and $CurrentUser -ne 'NT AUTHORITY\SYSTEM') {
    Write-Error "This script must run as SYSTEM, not '$CurrentUser'. Change the execution context in NinjaOne."
    exit 1
}

$Entries = @(Get-TeamViewerEntry)
if ($Entries.Count -eq 0) {
    Write-Log 'TeamViewer is not installed. Nothing to do.'
    exit 0
}

$Failed = $false
foreach ($Entry in $Entries) {
    $Label = "$($Entry.DisplayName) $($Entry.DisplayVersion)"
    $Major = Get-MajorVersion -Text $Entry.DisplayVersion

    if ($null -eq $Major) {
        Write-Log "Skipping $Label`: could not read its version."
        $Failed = $true
        continue
    }
    if ($Major -ge 15 -and -not $IncludeVersion15) {
        Write-Log "Skipping $Label`: version 15 or later, and 'Include Version 15' is not set."
        continue
    }

    try {
        if ($Entry.UninstallString -match '(?i)msiexec') {
            # MSI install: the key name is the product code.
            $ProductCode = $Entry.PSChildName
            Write-Log "Removing $Label with msiexec /x $ProductCode"
            $Process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/x $ProductCode /qn /norestart" -Wait -PassThru
            if ($Process.ExitCode -notin @(0, 1605, 3010)) {
                throw "msiexec exited with code $($Process.ExitCode)."
            }
        }
        else {
            # NSIS install: UninstallString is the quoted path to uninstall.exe.
            $Uninstaller = $Entry.UninstallString.Trim().Trim('"')
            if (-not (Test-Path -Path $Uninstaller)) {
                throw "Uninstaller not found at '$Uninstaller'."
            }
            Write-Log "Removing $Label with '$Uninstaller' /S"
            Start-Process -FilePath $Uninstaller -ArgumentList '/S' -Wait | Out-Null
        }

        $Gone = $false
        for ($Attempt = 1; $Attempt -le 36; $Attempt++) {
            $StillThere = Get-TeamViewerEntry | Where-Object { $_.PSChildName -eq $Entry.PSChildName }
            if ($null -eq $StillThere) { $Gone = $true; break }
            Start-Sleep -Seconds 5
        }
        if (-not $Gone) {
            throw 'The uninstaller ran, but the registry entry is still present after 3 minutes.'
        }
        Write-Log "Removed $Label."
    }
    catch {
        Write-Log "FAILED to remove $Label`: $($_.Exception.Message)"
        $Failed = $true
    }
}

if ($Failed) {
    Write-Error 'At least one TeamViewer installation was not removed. See the log above.'
    exit 1
}
exit 0
