#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if command -v xdg-user-dir >/dev/null 2>&1; then
    DESKTOP_DIR="$(xdg-user-dir DESKTOP)"
else
    DESKTOP_DIR="$HOME/Desktop"
fi

mkdir -p "$DESKTOP_DIR"
cat > "$DESKTOP_DIR/Nexmap.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Nexmap
Comment=Nmap taramalarını görüntüle
Exec="$APP_DIR/launch.sh"
Path=$APP_DIR
Icon=$APP_DIR/assets/nexmap-logo.png
Terminal=false
Categories=Network;Utility;
EOF
chmod +x "$DESKTOP_DIR/Nexmap.desktop"
printf 'Nexmap kısayolu oluşturuldu: %s\n' "$DESKTOP_DIR/Nexmap.desktop"
printf 'Gerekirse simgeye sağ tıklayıp "Başlatmaya izin ver" seçeneğini seçin.\n'
