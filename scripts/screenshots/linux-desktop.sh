#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The Linux tray icon and its menu on a virtual Xfce panel, and the interface
# in its own window (Chromium app mode), on an Ubuntu machine (CI runner or a
# throw-away VM; uses sudo for packages).
#   scripts/screenshots/linux-desktop.sh <varsto binary> <demo work dir> <out dir>
# The app window shows the demo laptop of demo-vault.sh; the tray runs on a
# small vault of its own. Writes linux-tray-light/-dark.png and linux-app-light/-dark.png.
set -euo pipefail
bin="$(realpath "$1")"; work="$(realpath "$2")"; out="$(mkdir -p "$3" && realpath "$3")"
raw="$out/raw"; mkdir -p "$raw"
SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update -qq
$SUDO apt-get install -y -qq xvfb xfce4-panel xfce4-session xfconf dbus-x11 imagemagick xdotool openbox fonts-noto-core libdbusmenu-gtk3-4 python3-pil >/dev/null
export DISPLAY=:99
Xvfb :99 -screen 0 1280x800x24 >/dev/null 2>&1 &
sleep 2
eval "$(dbus-launch --sh-syntax)"
# The distribution's default panel (with the status tray), so the panel does
# not stop at its first-run question.
mkdir -p ~/.config/xfce4/panel ~/.config/xfce4/xfconf/xfce-perchannel-xml
[ -f /etc/xdg/xfce4/panel/default.xml ] && cp /etc/xdg/xfce4/panel/default.xml ~/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml
t="$work/tray"; mkdir -p "$t/files" "$t/storage"
export VARSTO_PASSPHRASE=shots-passphrase-123
init="$("$bin" --home "$t/home" init --name laptop --json)"
rw="$(echo "$init" | python3 -c 'import json,re,sys; k=json.load(sys.stdin)["kit"].split("RECOVERY WORDS")[1]; print(" ".join(re.findall(r"\d+\.\s+([a-z]+)", k)))')"
"$bin" --home "$t/home" storage add-local box "$t/storage" >/dev/null
VARSTO_RECOVERY_WORDS="$rw" "$bin" --home "$t/home" folder add Documents "$t/files" >/dev/null
printf 'notes\n' > "$t/files/notes.md"
"$bin" --home "$t/home" sync >/dev/null
# The panel and its menu once per theme: GTK_THEME picks Adwaita's light or dark
# variant for the panel and the tray menu. The tray program is started after the
# panel each time so it registers its icon with that panel.
tray_shot() {
  scheme="$1"; gtk=Adwaita; [ "$scheme" = dark ] && gtk=Adwaita:dark
  GTK_THEME="$gtk" xfce4-panel --disable-wm-check >/dev/null 2>&1 &
  panel=$!
  sleep 4
  GTK_THEME="$gtk" nohup "$bin" --home "$t/home" tray > "$work/tray-$scheme.log" 2>&1 &
  tray=$!
  sleep 8
  import -window root "$raw/linux-desktop-$scheme.png"
  # The Varsto icon is the right-most blue cluster in the top panel.
  pos="$(python3 - "$raw/linux-desktop-$scheme.png" <<'PY'
import sys
from PIL import Image
im = Image.open(sys.argv[1]).convert('RGB')
xs = []
for x in range(im.width // 2, im.width):
    for y in range(2, 26):
        r, g, b = im.getpixel((x, y))
        if b > 150 and r < 110 and g < 130 and b - r > 60:
            xs.append(x); break
if xs:
    xs.sort(); cluster = [xs[-1]]
    for x in reversed(xs[:-1]):
        if cluster[-1] - x <= 3: cluster.append(x)
        else: break
    print((max(cluster) + min(cluster)) // 2, 13)
PY
)"
  if [ -n "$pos" ]; then
    set -- $pos
    xdotool mousemove "$1" "$2" click 3
    sleep 2
    import -window root "$raw/linux-tray-menu-$scheme.png"
    left=$(( $1 - 260 > 0 ? $1 - 260 : 0 ))
    convert "$raw/linux-tray-menu-$scheme.png" -crop 520x300+${left}+0 +repage "$out/linux-tray-$scheme.png"
    xdotool key Escape; sleep 1
    # Off the icon, or its tooltip covers the app window's top bar later.
    xdotool mousemove 120 620; sleep 1
    echo "tray icon ($scheme) at $1 $2"
  else
    echo "tray icon not found on the panel ($scheme)" >&2
    tail -20 "$work/tray-$scheme.log" >&2
  fi
  if [ "$scheme" = light ]; then
    # Stop this pair; the dark round starts its own. The last panel stays.
    kill "$tray" "$panel" 2>/dev/null || true
    sleep 2
  else
    echo "$tray" >> "$work/pids"
  fi
}
tray_shot light
tray_shot dark
# The interface in its own window, on the demo laptop.
openbox >/dev/null 2>&1 &
sleep 1
chrome="${CHROMIUM:-$(python3 -c 'from playwright.sync_api import sync_playwright as s
with s() as p: print(p.chromium.executable_path)' 2>/dev/null || true)}"
[ -x "$chrome" ] || chrome="$(command -v chromium || command -v google-chrome || true)"
port="$(python3 -c "import json;print(json.load(open('$work/laptop.json'))['port'])")"
token="$(python3 -c "import json;print(json.load(open('$work/laptop.json'))['token'])")"
# The window opens with a one-time start code, not the session token.
boot="$(curl -fsS -X POST "http://127.0.0.1:$port/api/session/boot" -H "X-Varsto-Token: $token" -d '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["boot"])')"
nohup "$chrome" --no-sandbox --disable-gpu --no-first-run --password-store=basic --disable-infobars \
  --test-type --user-data-dir="$work/chrome-profile" "--app=http://127.0.0.1:$port/?boot=$boot" \
  --remote-debugging-port=9333 \
  --window-size=1280,772 --window-position=0,28 > "$work/app-window.log" 2>&1 &
echo $! >> "$work/pids"
sleep 15
# Light first, as the window opens (the browser's default scheme)...
import -window root "$raw/linux-app-full-light.png"
convert "$raw/linux-app-full-light.png" -crop 1280x772+0+28 +repage "$out/linux-app-light.png"
# ...then the same window with the dark scheme emulated over the DevTools port
# (no second start). The emulation ends when the connection closes, so the
# capture is taken while it is open.
python3 - "$raw/linux-app-full-dark.png" <<'PY' || echo "dark emulation failed" >&2
import subprocess, sys, time
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.connect_over_cdp("http://127.0.0.1:9333")
    for ctx in b.contexts:
        for page in ctx.pages:
            page.emulate_media(color_scheme="dark")
            print("page", page.url.split("?")[0], len(page.inner_text("body")), "chars")
    time.sleep(12)
    subprocess.run(["import", "-window", "root", sys.argv[1]], check=True)
PY
convert "$raw/linux-app-full-dark.png" -crop 1280x772+0+28 +repage "$out/linux-app-dark.png"
ls -la "$out"
