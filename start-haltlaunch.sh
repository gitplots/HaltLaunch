#!/bin/sh
# HaltLaunch first start on Linux and macOS. Run it as your normal user after you unpack the
# archive:   ./start-haltlaunch.sh
# It installs nothing by itself and never asks for a password. It opens the guided setup in
# PowerShell 7 (the pwsh command), which lists what each step does and asks before any change.
# You can read the setup first: setup/Start-HaltLaunchSetup.ps1
#   ./start-haltlaunch.sh          the guided setup (what is set up, what is missing)
#   ./start-haltlaunch.sh menu     the HaltLaunch menu
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ "$(id -u)" = "0" ]; then
    echo "This is the administrator account (root). Run HaltLaunch as your normal user; it never runs as root."
    exit 1
fi
if [ ! -f "$here/HaltLaunch/HaltLaunch.psd1" ] || [ ! -f "$here/setup/Start-HaltLaunchSetup.ps1" ]; then
    echo "Unpack the whole archive first, then run start-haltlaunch.sh from the unpacked folder."
    exit 1
fi
if ! command -v pwsh >/dev/null 2>&1; then
    echo "HaltLaunch needs PowerShell 7 (the pwsh command), and it is not installed."
    echo "Get it from Microsoft, for your system:"
    echo "  https://learn.microsoft.com/powershell/scripting/install/installing-powershell"
    echo "Then run this file again. Nothing was changed."
    exit 1
fi

if [ "${1:-}" = "menu" ]; then
    shift
    exec pwsh -NoProfile -File "$here/app/Start-HaltLaunchMenu.ps1" "$@"
fi
exec pwsh -NoProfile -File "$here/setup/Start-HaltLaunchSetup.ps1" "$@"
