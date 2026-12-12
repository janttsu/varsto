#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Sign (or check) the release checksum list with the release key.
#
#   scripts/sign-release.sh [SHA256SUMS]            sign, writes SHA256SUMS.sig next to it and,
#                                                   when manifest.json is next to the list,
#                                                   manifest.json.minisig for it
#   scripts/sign-release.sh --verify [SHA256SUMS]   check both signatures against release-key.pub
#   scripts/sign-release.sh --public-key            print the public key file for the private key
#
# The default list is website/public/downloads/SHA256SUMS. Before signing,
# every file listed must be present next to the list with the listed SHA-256,
# so sign last, after every file (including a Mac-built disk image) is in.
#
# The updater refuses a release whose manifest.json has no valid
# manifest.json.minisig (an unsigned manifest could name an old release), so
# sign after the manifest is final.
#
# The signature is minisign-compatible (Ed25519 over the BLAKE2b-512 hash of
# the file, plus a signed trusted comment), so `minisign -Vm SHA256SUMS -p
# release-key.pub` verifies it as well as `varsto verify-release`. Signing
# uses OpenSSL 3 (LibreSSL lacks raw Ed25519); set OPENSSL to pick a binary.
#
# Every file gets a SECOND signature, SLH-DSA-SHAKE-256s (FIPS 205), made by
# tools/varsto-slh: SHA256SUMS.slh (and manifest.json.slh), over the trusted
# comment of the minisign signature and the file. The updater needs both.
# The private key is the maintainer's release key (online during the alpha, on an
# offline machine from the beta): a PEM file
# (VARSTO_RELEASE_KEY) and its 8-byte key id in hex in the same place with
# the extension .id, plus the SLH-DSA secret key file (VARSTO_RELEASE_SLH_KEY,
# made with `varsto-slh keygen`). See RELEASING.md.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
key="${VARSTO_RELEASE_KEY:-}"
pub="$root/release-key.pub"
slhpub="$root/release-key-slh.pub"
slhkey="${VARSTO_RELEASE_SLH_KEY:-}"
mode=sign
case "${1:-}" in
  --verify) mode=verify; shift ;;
  --public-key) mode=public; shift ;;
  -h|--help) sed -n '3,30p' "$0"; exit 0 ;;
esac
sums="${1:-$root/website/public/downloads/SHA256SUMS}"

pick_openssl() {
  for o in "${OPENSSL:-}" openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    [ -n "$o" ] && command -v "$o" >/dev/null 2>&1 || continue
    "$o" version 2>/dev/null | grep -q '^OpenSSL [3-9]' && { echo "$o"; return; }
  done
  echo "OpenSSL 3 is required (macOS: brew install openssl@3)" >&2
  exit 1
}
ossl="$(pick_openssl)"

# The SLH-DSA-SHAKE-256s half of the signature (FIPS 205, hash based). The
# tool is tools/varsto-slh; VARSTO_SLH points at a built binary, otherwise it is
# built here with `cargo build --release --locked` (a few seconds, no native code).
slh_tool() {
  if [ -n "${VARSTO_SLH:-}" ]; then
    [ -x "$VARSTO_SLH" ] || { echo "VARSTO_SLH=$VARSTO_SLH is not an executable" >&2; exit 1; }
    echo "$VARSTO_SLH"; return
  fi
  command -v cargo >/dev/null 2>&1 || { echo "the SLH-DSA tool is needed: install Rust (cargo) or set VARSTO_SLH to a built tools/varsto-slh binary" >&2; exit 1; }
  local tdir="${CARGO_TARGET_DIR:-$root/tools/varsto-slh/target}"
  CARGO_TARGET_DIR="$tdir" cargo build --release --locked --quiet --manifest-path "$root/tools/varsto-slh/Cargo.toml" >&2 \
    || { echo "cannot build tools/varsto-slh" >&2; exit 1; }
  echo "$tdir/release/varsto-slh"
}
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

b64() { "$ossl" base64 -A; }
unb64() { "$ossl" base64 -d -A; }
hex2bin() { local h; h="$(tr -d ' \n' | sed 's/../\\x&/g')"; printf '%b' "$h"; }
bin2hex() { od -An -v -tx1 | tr -d ' \n'; }

# Public key file (minisign format): "Ed" || key id || 32-byte public key.
public_key() {
  [ -n "$key" ] && [ -f "$key" ] || { echo "no release key: set VARSTO_RELEASE_KEY to the private key file" >&2; exit 1; }
  local id; id="$(cat "${key%.pem}.id")"
  "$ossl" pkey -in "$key" -pubout -outform DER | tail -c 32 > "$tmp/pk"
  # Shown like minisign: the id as a little-endian number in hex.
  local shown; shown="$(printf '%s' "$id" | fold -w2 | awk '{a[NR]=$0} END {for (i = NR; i > 0; i--) printf "%s", toupper(a[i])}')"
  echo "untrusted comment: minisign public key $shown"
  { printf 'Ed'; printf '%s' "$id" | hex2bin; cat "$tmp/pk"; } | b64
  echo
}

# verify FILE SIGFILE SLHFILE
verify_one() {
  local sums="$1" sigf="$2" slhf="$3"
  [ -f "$sigf" ] || { echo "missing $sigf" >&2; return 1; }
  sed -n 2p "$pub" | unb64 > "$tmp/pub.bin"
  sed -n 2p "$sigf" | unb64 > "$tmp/sig.bin"
  sed -n 4p "$sigf" | unb64 > "$tmp/gsig.bin"
  local trusted; trusted="$(sed -n 3p "$sigf")"
  trusted="${trusted#trusted comment: }"
  [ "$(head -c 2 "$tmp/sig.bin")" = "ED" ] || { echo "not a prehashed (ED) signature" >&2; return 1; }
  [ "$(head -c 10 "$tmp/pub.bin" | tail -c 8 | bin2hex)" = "$(head -c 10 "$tmp/sig.bin" | tail -c 8 | bin2hex)" ] \
    || { echo "signed with a different key than release-key.pub" >&2; return 1; }
  # Ed25519 SubjectPublicKeyInfo: fixed DER prefix + the 32 key bytes.
  { printf '%b' '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; tail -c 32 "$tmp/pub.bin"; } > "$tmp/pub.der"
  tail -c 64 "$tmp/sig.bin" > "$tmp/s"
  "$ossl" dgst -blake2b512 -binary "$sums" > "$tmp/h"
  "$ossl" pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pub.der" -rawin -in "$tmp/h" -sigfile "$tmp/s" >/dev/null \
    || { echo "BAD signature on $sums" >&2; return 1; }
  { cat "$tmp/s"; printf '%s' "$trusted"; } > "$tmp/g"
  "$ossl" pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pub.der" -rawin -in "$tmp/g" -sigfile "$tmp/gsig.bin" >/dev/null \
    || { echo "BAD signature on the trusted comment of $sigf" >&2; return 1; }
  "$slh" verify --kind release --pub "$slhpub" --minisig "$sigf" --sig "$slhf" "$sums" >/dev/null \
    || { echo "BAD or missing SLH-DSA signature $slhf for $sums" >&2; return 1; }
  echo "good signatures (Ed25519 and SLH-DSA): $sums ($trusted)"
}

verify() {
  verify_one "$sums" "$sums.sig" "$sums.slh" || return 1
  local manifest; manifest="$(dirname "$sums")/manifest.json"
  if [ -f "$manifest" ]; then
    verify_one "$manifest" "$manifest.minisig" "$manifest.slh" || return 1
  fi
}

# sign_one FILE SIGFILE SLHFILE: the minisign-compatible signature of FILE, then the SLH-DSA one.
sign_one() {
  local file="$1" sigf="$2" slhf="$3" trusted
  trusted="$(printf 'timestamp:%s\tfile:%s\tversion:%s' "$(date +%s)" "$(basename "$file")" "$version")"
  "$ossl" dgst -blake2b512 -binary "$file" > "$tmp/h"
  "$ossl" pkeyutl -sign -inkey "$key" -rawin -in "$tmp/h" -out "$tmp/s"
  { cat "$tmp/s"; printf '%s' "$trusted"; } > "$tmp/g"
  "$ossl" pkeyutl -sign -inkey "$key" -rawin -in "$tmp/g" -out "$tmp/gs"
  {
    echo "untrusted comment: signature from the Varsto release key"
    { printf 'ED'; cat "${key%.pem}.id" | hex2bin; cat "$tmp/s"; } | b64; echo
    echo "trusted comment: $trusted"
    b64 < "$tmp/gs"; echo
  } > "$sigf.new"
  mv "$sigf.new" "$sigf"
  "$slh" sign --kind release --secret "$slhkey" --pub "$slhpub" --minisig "$sigf" --out "$slhf" "$file"
}

case "$mode" in
  public) public_key; exit 0 ;;
  verify) slh="$(slh_tool)"; verify; exit $? ;;
esac

[ -f "$sums" ] || { echo "no $sums" >&2; exit 1; }
[ -n "$key" ] && [ -f "$key" ] || { echo "no release key (set VARSTO_RELEASE_KEY to the private key file); $sums stays unsigned" >&2; exit 1; }
[ -n "$slhkey" ] && [ -f "$slhkey" ] || { echo "no SLH-DSA release key (set VARSTO_RELEASE_SLH_KEY to the secret key file made by varsto-slh keygen, RELEASING.md); $sums stays unsigned: the updater refuses a release without it" >&2; exit 1; }
dir="$(cd "$(dirname "$sums")" && pwd)"
# Everything listed must be here and match; anything unlisted is reported.
(cd "$dir" && sha256sum --version >/dev/null 2>&1 && sha256sum -c --quiet "$(basename "$sums")") \
  || (cd "$dir" && shasum -a 256 -c --quiet "$(basename "$sums")") \
  || { echo "files do not match $sums; not signing" >&2; exit 1; }
for f in "$dir"/*; do
  n="$(basename "$f")"
  case "$n" in SHA256SUMS|SHA256SUMS.sig|SHA256SUMS.slh|manifest.json|manifest.json.minisig|manifest.json.slh|release-key.pub|release-key-slh.pub) continue ;; esac
  grep -q "  $n\$" "$sums" || echo "note: $n is not listed in $(basename "$sums") (not covered by the signature)" >&2
done
[ "$(public_key)" = "$(cat "$pub")" ] || { echo "the key at $key does not match release-key.pub" >&2; exit 1; }

slh="$(slh_tool)"
version="$(grep -m1 '^version' "$root/Cargo.toml" | sed 's/.*"\(.*\)".*/\1/')"
sign_one "$sums" "$sums.sig" "$sums.slh"
manifest="$dir/manifest.json"
[ -f "$manifest" ] && sign_one "$manifest" "$manifest.minisig" "$manifest.slh"
verify
