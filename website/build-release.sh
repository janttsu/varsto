#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Shield-1.0.0
# Build release archives for the website downloads directory.
#
# Usage: website/build-release.sh [target ...]
# Default targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl,
# x86_64-pc-windows-gnu and, when cargo-zigbuild is available,
# aarch64-apple-darwin (cross-compiled command line, packaged as a lite app).
# aarch64-unknown-linux-musl needs aarch64-linux-musl-gcc on PATH
# (https://musl.cc/aarch64-linux-musl-cross.tgz). The x86_64 musl build uses
# musl-gcc when it is installed, otherwise the host gcc.
# Windows is not packaged here: the cross-compiled varsto.exe and varsto-window.exe
# are staged in dist/windows/app and CI turns them into Varsto-<version>-setup.exe
# (installer/windows/build.ps1, Inno Setup, on a Windows runner).
# Output: website/public/downloads/<name>, SHA256SUMS, manifest.json, source archive,
# and SHA256SUMS.sig when the release key is available (scripts/sign-release.sh;
# without it the list stays unsigned and deploy.sh refuses to publish it).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
version="$(grep -m1 '^version' "$root/Cargo.toml" | sed 's/.*"\(.*\)".*/\1/')"
out="$root/website/public/downloads"
mkdir -p "$out"
# Keep a Mac-built native app (Varsto-<version>-macos.dmg) if one is already here.
for f in "$out"/varsto-"$version"-* "$out"/Varsto-"$version"-*; do
  [ -e "$f" ] || continue
  case "$f" in *"/Varsto-$version-macos.dmg") ;; *) rm -f "$f" ;; esac
done
rm -f "$out/SHA256SUMS" "$out/SHA256SUMS.sig" "$out/manifest.json" "$out/manifest.json.minisig"
targets=("$@")
have_zig=0
command -v cargo-zigbuild >/dev/null 2>&1 && have_zig=1
if [ ${#targets[@]} -eq 0 ]; then
  targets=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu)
  [ "$have_zig" = 1 ] && targets+=(aarch64-apple-darwin)
fi
mac_bins=()

build_target() {
  local t="$1"
  case "$t" in
    *apple-darwin*)
      if [ "$have_zig" != 1 ]; then echo "!! cargo-zigbuild missing, cannot build $t" >&2; return 1; fi
      cargo zigbuild --release --target "$t" -p varsto-cli 2>&1 | grep -vE "^\s+(Compiling|Downloaded|Downloading)" | tail -40 ;;
    *musl*)
      # x86_64: musl-gcc when present (Debian/Ubuntu musl-tools). Otherwise the
      # host gcc: its distribution default _FORTIFY_SOURCE emits __memcpy_chk,
      # which musl lacks, and its default C23 mode breaks linking against musl,
      # so the fallback uses gnu17 and turns fortify off.
      # Other architectures need a musl cross compiler named <arch>-linux-musl-gcc.
      # The host gcc cannot link them.
      arch="${t%%-*}"
      musl_cflags="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
      if [ "$arch" = x86_64 ]; then
        if musl_cc="$(command -v musl-gcc)"; then
          :
        else
          musl_cc=gcc
          musl_cflags="-std=gnu17 $musl_cflags"
        fi
      else
        musl_cc="$(command -v "${arch}-linux-musl-gcc" || true)"
        if [ -z "$musl_cc" ]; then
          echo "!! ${arch}-linux-musl-gcc missing, cannot build $t" >&2
          return 1
        fi
      fi
      cc_var="CC_${arch}_unknown_linux_musl"
      cflags_var="CFLAGS_${arch}_unknown_linux_musl"
      if [ -z "${!cc_var:-}" ]; then export "$cc_var=$musl_cc"; fi
      if [ -z "${!cflags_var:-}" ]; then export "$cflags_var=$musl_cflags"; fi
      # Rust links the final binary with the host cc unless told otherwise,
      # and the host ld rejects aarch64 flags such as --fix-cortex-a53-843419.
      if [ "$arch" != x86_64 ]; then
        linker_var="CARGO_TARGET_$(printf '%s' "$arch" | tr '[:lower:]' '[:upper:]')_UNKNOWN_LINUX_MUSL_LINKER"
        if [ -z "${!linker_var:-}" ]; then export "$linker_var=$musl_cc"; fi
        echo "   musl linker ($t): ${!linker_var}"
      fi
      echo "   musl C compiler ($t): ${!cc_var} (CFLAGS: ${!cflags_var})"
      cargo build --release --target "$t" -p varsto-cli 2>&1 | grep -vE "^\s+(Compiling|Downloaded|Downloading)" | tail -40 ;;
    *windows-gnu*)
      export CC_x86_64_pc_windows_gnu="${CC_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-gcc}" AR_x86_64_pc_windows_gnu="${AR_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ar}"
      # varsto.exe (service, tray, command line) and varsto-window.exe (the native window, WebView2).
      cargo build --release --target "$t" -p varsto-cli -p varsto-window 2>&1 | grep -vE "^\s+(Compiling|Downloaded|Downloading)" | tail -40 ;;
    *)
      cargo build --release --target "$t" -p varsto-cli 2>&1 | grep -vE "^\s+(Compiling|Downloaded|Downloading)" | tail -40 ;;
  esac
}

for t in "${targets[@]}"; do
  echo "== building $t"
  if ! build_target "$t"; then echo "!! build failed for $t, skipping" >&2; continue; fi
  case "$t" in
    *windows*)
      # Input of the installer build, not a download.
      winapp="$root/dist/windows/app"
      rm -rf "$winapp"; mkdir -p "$winapp"
      cp "$root/target/$t/release/varsto.exe" "$root/target/$t/release/varsto-window.exe" "$winapp/"
      cp "$root/README.md" "$root/LICENSE" "$root/NOTICE" "$root/TRADEMARK.md" "$winapp/"
      continue
      ;;
  esac
  stage="$(mktemp -d)"
  name="varsto-$version-$t"
  mkdir -p "$stage/$name"
  cp "$root/README.md" "$root/LICENSE" "$root/NOTICE" "$root/TRADEMARK.md" "$stage/$name/"
  case "$t" in
    *apple-darwin*)
      mac_bins+=("$root/target/$t/release/varsto")
      cp "$root/target/$t/release/varsto" "$stage/$name/"
      tar -C "$stage" -czf "$out/$name.tar.gz" "$name"
      arch="Apple Silicon"; [[ "$t" == x86_64* ]] && arch="Intel"
      ;;
    *)
      cp "$root/target/$t/release/varsto" "$stage/$name/"
      # Host strip corrupts a cross-compiled binary. Use the musl cross strip
      # when this target has one (aarch64-linux-musl-strip).
      arch="${t%%-*}"
      if command -v "${arch}-linux-musl-strip" >/dev/null 2>&1; then
        "${arch}-linux-musl-strip" "$stage/$name/varsto" 2>/dev/null || true
      elif [ "$arch" = x86_64 ] || [ "$arch" = "$(uname -m)" ]; then
        strip "$stage/$name/varsto" 2>/dev/null || true
      fi
      cp "$root/brand/logo.svg" "$stage/$name/varsto.svg"
      printf '[Desktop Entry]\nType=Application\nName=Varsto\nComment=Encrypted sync with your own storage\nExec=varsto tray --open\nIcon=varsto\nTerminal=false\nCategories=Network;Utility;\n' > "$stage/$name/varsto.desktop"
      printf 'Varsto for Linux (alpha; static binary).\n\n./varsto            tray icon + background service (default)\n./varsto desktop    service + browser interface, no tray\n./varsto service install   start the tray app at login (autostart entry)\n./varsto update     self-update from the download page\nInstall: copy varsto to ~/.local/bin, varsto.desktop to ~/.local/share/applications and varsto.svg to ~/.local/share/icons/hicolor/scalable/apps/.\n' > "$stage/$name/README-Linux.txt"
      tar -C "$stage" -czf "$out/$name.tar.gz" "$name"
      ;;
  esac
  rm -rf "$stage"
done

# macOS app bundles, one per architecture (cross-compiled: Rust binary only, no
# menu bar; the native menu-bar app is built on a Mac with apps/macos/build.sh).
if [ -f "$out/Varsto-$version-macos.dmg" ]; then
  echo "== Varsto.app (built on a Mac, kept)"
  mac_bins=()
fi
for bin in "${mac_bins[@]}"; do
  case "$bin" in *aarch64*) label=apple-silicon; arch_text="Apple Silicon" ;; *) label=intel; arch_text="Intel" ;; esac
  echo "== Varsto.app ($label, cross-compiled)"
  stage="$(mktemp -d)"
  app="$stage/Varsto.app/Contents"
  mkdir -p "$app/MacOS" "$app/Resources"
  cp "$bin" "$app/MacOS/varsto"; chmod 755 "$app/MacOS/varsto"
  cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Varsto</string>
  <key>CFBundleDisplayName</key><string>Varsto</string>
  <key>CFBundleIdentifier</key><string>net.varsto.app.alpha</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleExecutable</key><string>varsto</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>Varsto</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict>
</plist>
PLIST
  cp "$root/README.md" "$root/LICENSE" "$root/NOTICE" "$root/TRADEMARK.md" "$app/Resources/"
  [ -f "$root/brand/Varsto.icns" ] && cp "$root/brand/Varsto.icns" "$app/Resources/Varsto.icns"
  cat > "$stage/README-macOS.txt" <<TXT
Varsto $version for macOS ($arch_text; alpha; unsigned; cross-compiled, no menu-bar icon).

The app is not signed or notarised. The first time, right-click Varsto.app and
choose Open, or run:  xattr -dr com.apple.quarantine Varsto.app
Double-clicking starts the background service and opens the local interface in
your browser. Command line: Varsto.app/Contents/MacOS/varsto --help
To start at login: Varsto.app/Contents/MacOS/varsto service install
TXT
  (cd "$stage" && zip -qr "$out/Varsto-$version-macos-$label-lite.zip" Varsto.app README-macOS.txt)
  rm -rf "$stage"
done

# Android APK, if the app has been built (apps/android/build.sh).
# Publish the release APK. The debug-named copy is the same bytes: the daily
# list's stable name still ends in android-debug.apk.
rel=""
for f in "$root/apps/android/app/build/outputs/apk/release"/*.apk; do
  [ -f "$f" ] || continue
  case "$f" in *-unsigned.apk) ;; *) rel="$f" ;; esac
done
if [ -n "$rel" ]; then
  echo "== Android APK (release)"
  cp "$rel" "$out/varsto-$version-android.apk"
  cp "$rel" "$out/varsto-$version-android-debug.apk"
elif [ -f "$root/apps/android/app/build/outputs/apk/debug/app-debug.apk" ]; then
  echo "== Android debug APK present; not publishing it (a release build needs the VARSTO_ANDROID_* signing variables)" >&2
fi

"$root/website/assemble-release.sh" "$out"
