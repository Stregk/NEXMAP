#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Nexmap requires Python 3. Install it with your distribution's package manager." >&2
    exit 1
fi

if ! python3 -c 'import tkinter' >/dev/null 2>&1; then
    echo "Python Tk support is missing. Install python3-tk (Debian/Ubuntu), python-tkinter (Fedora), or tk (Arch)." >&2
    exit 1
fi

exec python3 "$APP_DIR/app.py" "$@"
