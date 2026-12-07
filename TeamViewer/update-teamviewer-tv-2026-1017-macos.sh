#!/bin/bash
# ==============================================================================
# Script:      update-teamviewer-tv-2026-1017-macos.sh
# Description: Updates an existing TeamViewer 15 (full client or Host) in /Applications to
#              15.84.7 or later (bulletin TV-2026-1017). Never installs TeamViewer where it is
#              absent, and never touches QuickSupport (a run-on-demand app; delete it instead).
#              Steps: read the installed version; exit if absent or current; download the
#              matching DMG; refuse any .pkg not signed by TeamViewer through an Apple-issued
#              Developer ID; install it; read the version again and fail unless it is current.
#              TeamViewer bulletin: https://www.teamviewer.com/en-us/resources/trust-center/security-bulletins/tv-2026-1017/
# Context:     Runs as ROOT via RMM (NinjaOne). Root is required to install a package.
# Shell:       Written for bash 3.2 (macOS /bin/bash). NinjaOne ran the first zsh version with
#              bash despite its #!/bin/zsh line ("autoload: command not found", 2026-12-07), so
#              this avoids zsh-only features and works under bash, sh or zsh.
# Exit codes:  0 = updated, already current, or not installed; 1 = skipped or failed.
# ==============================================================================

set -euo pipefail

# --- Configuration -----------------------------------------------------------
readonly SCRIPT_NAME="update-teamviewer-tv-2026-1017"
readonly MIN_VERSION="15.84.7"
readonly FULL_DMG_URL="https://download.teamviewer.com/download/TeamViewer.dmg"
readonly HOST_DMG_URL="https://download.teamviewer.com/download/TeamViewerHost.dmg"

work_dir=""
mount_point=""

# --- Functions ---------------------------------------------------------------
log_info()  { echo "[INFO] ${SCRIPT_NAME}: [${NINJA_ORGANIZATION_NAME:-}] [$(hostname -s)] $1"; }
log_error() { echo "ERROR: ${SCRIPT_NAME}: [${NINJA_ORGANIZATION_NAME:-}] [$(hostname -s)] $1" >&2; }

cleanup() {
    if [ -n "${mount_point}" ] && [ -d "${mount_point}" ]; then
        hdiutil detach "${mount_point}" -quiet -force 2>/dev/null || true
    fi
    if [ -n "${work_dir}" ] && [ -d "${work_dir}" ]; then
        rm -rf "${work_dir}"
    fi
}
trap cleanup EXIT

# version_at_least A B: succeeds when dotted version A >= B. Compares up to four numeric parts;
# missing parts count as 0 and any non-digit characters in a part are ignored.
version_at_least() {
    local a="$1" b="$2" i x y
    for i in 1 2 3 4; do
        x="$(echo "${a}" | cut -d. -f"${i}" | tr -cd '0-9')"
        y="$(echo "${b}" | cut -d. -f"${i}" | tr -cd '0-9')"
        x="${x:-0}"; y="${y:-0}"
        if [ "$((10#${x}))" -gt "$((10#${y}))" ]; then return 0; fi
        if [ "$((10#${x}))" -lt "$((10#${y}))" ]; then return 1; fi
    done
    return 0
}

app_version() {
    # Prints CFBundleShortVersionString of the given .app, or nothing if unreadable.
    defaults read "$1/Contents/Info" CFBundleShortVersionString 2>/dev/null || true
}

# --- Main --------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    log_error "This script must run as root. Change the execution context in NinjaOne."
    exit 1
fi

app_path=""
dmg_url=""
if [ -d "/Applications/TeamViewer.app" ]; then
    app_path="/Applications/TeamViewer.app"
    dmg_url="${FULL_DMG_URL}"
elif [ -d "/Applications/TeamViewerHost.app" ]; then
    app_path="/Applications/TeamViewerHost.app"
    dmg_url="${HOST_DMG_URL}"
else
    log_info "TeamViewer is not installed in /Applications. Nothing to do."
    exit 0
fi

current_version="$(app_version "${app_path}")"
if [ -z "${current_version}" ]; then
    log_error "Could not read the version of ${app_path}. Handle this device manually."
    exit 1
fi
log_info "Found ${app_path} version ${current_version}."

if version_at_least "${current_version}" "${MIN_VERSION}"; then
    log_info "Already at ${current_version}, which is ${MIN_VERSION} or later. Nothing to do."
    exit 0
fi
if ! version_at_least "${current_version}" "15"; then
    log_error "Version ${current_version} is older than TeamViewer 15. Handle this device manually."
    exit 1
fi

# TeamViewer 15.84.7's package refuses macOS below 13.5 ("macOS version 13.5 or later is
# required", seen on a 13.4 Mac Studio 2026-12-07). Check first so the failure says why.
readonly MIN_MACOS="13.5"
macos_version="$(sw_vers -productVersion)"
if ! version_at_least "${macos_version}" "${MIN_MACOS}"; then
    log_error "macOS ${macos_version} is below ${MIN_MACOS}, which TeamViewer ${MIN_VERSION} requires. Update macOS first (any 13.x from 13.5 up qualifies), or remove TeamViewer."
    exit 1
fi

work_dir="$(mktemp -d /private/tmp/tv-2026-1017.XXXXXX)"
dmg_path="${work_dir}/teamviewer.dmg"
mount_point="${work_dir}/mnt"
mkdir -p "${mount_point}"

log_info "Downloading ${dmg_url}"
if ! curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --output "${dmg_path}" "${dmg_url}"; then
    log_error "Download failed."
    exit 1
fi

if ! hdiutil attach "${dmg_path}" -nobrowse -readonly -noverify -mountpoint "${mount_point}" -quiet; then
    log_error "Could not mount the downloaded DMG."
    exit 1
fi

# The 15.84.7 DMGs hold "Install TeamViewer[Host].pkg" beside an installer app; search rather
# than hard-code the path, since the layout has changed between releases.
pkg_path="$(find "${mount_point}" -maxdepth 5 -name '*.pkg' -print 2>/dev/null | head -n 1 || true)"
if [ -z "${pkg_path}" ]; then
    log_error "No .pkg found in the DMG. Contents:"
    ls -laR "${mount_point}" >&2 || true
    exit 1
fi
log_info "Package: ${pkg_path}"

signature="$(pkgutil --check-signature "${pkg_path}" 2>&1 || true)"
# Match with case, not "printf | grep -q": grep -q exits on the first match, printf then dies of
# SIGPIPE, and pipefail turns that into a failed check on a correctly signed package (SMC-GFX-1,
# 2026-12-07). Whether it happens depends on timing, so it passed on the first Mac and failed here.
case "${signature}" in
    *"signed by a developer certificate issued by Apple"*) ;;
    *)
        log_error "Package is not signed with an Apple-issued Developer ID. Not installing it."
        printf '%s\n' "${signature}" >&2
        exit 1
        ;;
esac
case "${signature}" in
    *"Developer ID Installer: TeamViewer"*) ;;
    *)
        log_error "Package is not signed by TeamViewer. Not installing it."
        printf '%s\n' "${signature}" >&2
        exit 1
        ;;
esac
log_info "Package signature verified."

if ! installer -pkg "${pkg_path}" -target / ; then
    log_error "installer failed."
    exit 1
fi

new_version="$(app_version "${app_path}")"
if [ -z "${new_version}" ] || ! version_at_least "${new_version}" "${MIN_VERSION}"; then
    log_error "Install finished, but ${app_path} reports '${new_version}' instead of ${MIN_VERSION} or later. The download site may not have the fix yet."
    exit 1
fi

log_info "Updated TeamViewer from ${current_version} to ${new_version}."
exit 0
