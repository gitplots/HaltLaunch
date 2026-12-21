#!/bin/sh
# HaltLaunch web install for Linux and macOS. Run it as your normal user; it never uses sudo and
# never asks for a password.
#
# What it does, in this order:
#   1. Gets the SHA256SUMS file of the latest HaltLaunch release from GitHub (or of --version).
#   2. Shows what it will download and where it will put it, and asks for a yes.
#   3. Downloads the release's .tar.gz and compares its SHA-256 with the line in SHA256SUMS.
#      If they differ it stops and unpacks nothing.
#   4. Unpacks it to ~/.local/opt/haltlaunch (or --destination).
#   5. Starts the guided setup from that folder (start-haltlaunch.sh), which asks before any change.
# It changes nothing else: no setting, no shell file, nothing outside that folder.
#
# Two ways to run it:
#   a) Download it, read it, run it:
#        curl -fsSLO https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.sh
#        sh install.sh
#   b) In one line, without reading it first (this runs a script straight from the internet).
#      The README shows that line.
#
# Options:  --version 0.4.0   --destination FOLDER   --dry-run   --no-start
# To remove HaltLaunch again: setup/Uninstall-HaltLaunch.ps1 in the installed folder.
#
# Everything is inside main(), which is called on the last line: a download that was cut off
# runs nothing.
set -eu

say() { printf '%s\n' "$*"; }
stop() { say "$*" >&2; exit 1; }

main() {
    owner_repo="gitplots/HaltLaunch"
    site="https://github.com/$owner_repo"
    version=""
    dest=""
    dry=0
    start=1
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) [ $# -ge 2 ] || stop "--version needs a number, such as 0.4.0."; version="$2"; shift 2 ;;
            --destination) [ $# -ge 2 ] || stop "--destination needs a folder."; dest="$2"; shift 2 ;;
            --dry-run) dry=1; shift ;;
            --no-start) start=0; shift ;;
            *) stop "Unknown option: $1   (the options are --version, --destination, --dry-run, --no-start)" ;;
        esac
    done

    if [ "$(id -u)" = "0" ]; then
        stop "This is the administrator account (root). Run this as your normal user: HaltLaunch is installed for your own account and never runs as root."
    fi
    if [ -n "$version" ]; then
        case "$version" in
            *[!0-9.]*|.*|*.|*..*) stop "That is not a version number: $version" ;;
        esac
    fi
    for tool in curl tar; do
        command -v "$tool" >/dev/null 2>&1 || stop "This needs the $tool command, which is not installed. Nothing was changed."
    done
    if command -v sha256sum >/dev/null 2>&1; then hasher="sha256sum"
    elif command -v shasum >/dev/null 2>&1; then hasher="shasum -a 256"
    else stop "This needs sha256sum or shasum to check the download, and neither is installed. Nothing was changed."
    fi
    if ! command -v pwsh >/dev/null 2>&1; then
        say "HaltLaunch needs PowerShell 7 (the pwsh command), and it is not installed."
        say "Get it from Microsoft first, for your system:"
        say "  https://learn.microsoft.com/powershell/scripting/install/installing-powershell"
        stop "Then run this again. Nothing was downloaded."
    fi
    [ -n "${HOME:-}" ] || stop "HOME is not set, so there is no folder to install into."
    [ -n "$dest" ] || dest="$HOME/.local/opt/haltlaunch"
    case "$dest" in
        /*) ;;
        *) stop "The destination must be a full path that starts with /: $dest" ;;
    esac
    if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ] && [ ! -f "$dest/HaltLaunch/HaltLaunch.psd1" ]; then
        stop "$dest holds something other than HaltLaunch. Pick an empty folder with --destination. Nothing was changed."
    fi

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' INT TERM

    if [ -n "$version" ]; then sums_url="$site/releases/download/v$version/SHA256SUMS"
    else sums_url="$site/releases/latest/download/SHA256SUMS"
    fi
    fetch "$sums_url" "$work/SHA256SUMS" || stop "GitHub has no such release yet, or could not be reached. Nothing was downloaded. You can still get the tar.gz from $site/releases"

    # The one line that names the tar.gz: 64 hex characters, two spaces (or a space and a star), the name.
    line=$(grep -E '^[0-9a-f]{64} [ *]HaltLaunch-[0-9]+(\.[0-9]+){1,3}\.tar\.gz$' "$work/SHA256SUMS" | head -n 1 || true)
    [ -n "$line" ] || stop "The release's SHA256SUMS does not list a HaltLaunch tar.gz, so the download cannot be checked. Nothing was downloaded."
    expected=${line%% *}
    name=${line#* ?}
    found=${name#HaltLaunch-}
    found=${found%.tar.gz}
    if [ -n "$version" ] && [ "$found" != "$version" ]; then
        stop "Release $version lists $name, which is a different version. Nothing was downloaded."
    fi
    tar_url="$site/releases/download/v$found/$name"

    say "HaltLaunch $found"
    say "  download   $tar_url"
    say "  check      its SHA-256 must be $expected (from the release's SHA256SUMS)"
    say "  unpack to  $dest"
    if [ "$start" = "1" ]; then say "  then       start the guided setup, which asks before it changes anything"; fi
    if [ "$dry" = "1" ]; then
        say "Dry run: nothing was downloaded and nothing was changed."
        return 0
    fi
    ask "Download and unpack HaltLaunch $found? (y/N) " || stop "Nothing was downloaded and nothing was changed."

    fetch "$tar_url" "$work/$name" || stop "The download failed. Nothing was unpacked."
    actual=$($hasher "$work/$name" | cut -d ' ' -f 1)
    if [ "$actual" != "$expected" ]; then
        say "The download does not match the release's checksum." >&2
        say "  expected $expected" >&2
        say "  got      $actual" >&2
        stop "It was deleted. Nothing was unpacked."
    fi

    # Every entry must sit under HaltLaunch-<version>/ and none may climb out with "..".
    top="HaltLaunch-$found"
    if tar -tzf "$work/$name" | grep -v -E "^$top/" | grep -q . ; then stop "The archive holds something outside $top/. Nothing was unpacked."; fi
    if tar -tzf "$work/$name" | grep -q -E '(^|/)\.\.(/|$)'; then stop "The archive holds a path with '..' in it. Nothing was unpacked."; fi
    mkdir "$work/out"
    tar -xzf "$work/$name" -C "$work/out"
    [ -f "$work/out/$top/HaltLaunch/HaltLaunch.psd1" ] && [ -f "$work/out/$top/start-haltlaunch.sh" ] || stop "The archive is not a HaltLaunch download. Nothing was changed."

    # Put it in place: HaltLaunch's own folders are replaced, anything else in the folder is kept.
    mkdir -p "$dest/docs"
    for part in HaltLaunch app setup docs/addons docs/reference; do
        if [ -d "$work/out/$top/$part" ]; then
            rm -rf "${dest:?}/$part"
            mv "$work/out/$top/$part" "$dest/$part"
        fi
    done
    for part in docs/glossary.md README.md LICENSE NOTICE THIRD-PARTY-NOTICES.md SECURITY.md THREAT_MODEL.md CONTRIBUTING.md start-haltlaunch.sh; do
        if [ -f "$work/out/$top/$part" ]; then mv -f "$work/out/$top/$part" "$dest/$part"; fi
    done
    chmod 755 "$dest/start-haltlaunch.sh"
    say "HaltLaunch $found is in $dest"

    if [ "$start" = "1" ]; then
        if [ -r /dev/tty ]; then
            rm -rf "$work"
            trap - EXIT
            exec "$dest/start-haltlaunch.sh" </dev/tty
        fi
        say "To set it up, run:  $dest/start-haltlaunch.sh"
    else
        say "To set it up, run:  $dest/start-haltlaunch.sh"
    fi
}

# Downloads one address to one file: https only, and it fails on an error page.
fetch() {
    curl --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2"
}

# Asks a yes/no question on the terminal itself (in the one-line form, standard input is this
# script). A question that cannot be asked is a no.
ask() {
    if ! (: </dev/tty) 2>/dev/null; then
        say "There is no terminal to ask on, so the answer is no."
        return 1
    fi
    printf '%s' "$1" >/dev/tty
    answer=""
    read -r answer </dev/tty || answer=""
    case "$answer" in
        y|Y|yes|Yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

main "$@"
