#!/usr/bin/env bash
###############################################################################
# record-login-gif.sh — film the whole passwordless login and write docs/assets/login.gif
#
# What it does
#   1. Generates the RSA/TLS material the stack needs (in .demo-run/, gitignored)
#   2. Starts Keycloak (:18080) + Vaultwarden (:18000) in a container
#      (docker or podman — both CLIs are driven identically)
#   3. Configures the realm, the OIDC client and the test user (compose/keycloak/setup.sh)
#   4. Runs vaultwarden-masterless from this repo (host process, TLS on :18443)
#   5. Seeds a throwaway account (not filmed), then films a returning-user login
#      with Playwright (Chromium, video on) and converts the video to a GIF
#
# The filmed stack runs the intended experience: SSO_ONLY=true and
# AUTO_SSO_ENABLED=true, so opening the proxy lands on the identity provider with
# no Vaultwarden login screen and no email field. Override to film other modes:
#
#   SSO_ONLY=false AUTO_SSO_ENABLED=false ./record-login-gif.sh   # form entry
#
# Usage
#   ./record-login-gif.sh                 # release build, writes ../docs/assets/login.gif
#   ./record-login-gif.sh --mfa           # enable MFA through the UI, log in with
#                                         # TOTP + remember, F5, read the credential
#                                         # (writes ../docs/assets/mfa-login.gif)
#   ./record-login-gif.sh --debug         # debug build (much faster to compile)
#   ./record-login-gif.sh --keep          # leave the stack running afterwards
#   ./record-login-gif.sh --out /tmp/a.gif --width 1000 --fps 15
#
# Requirements: a container engine, openssl, node+bun, ffmpeg, curl.
###############################################################################

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

WORK="$SCRIPT_DIR/.demo-run"
OUT=""
PROFILE="release"
MFA=0
WIDTH=900
FPS=12
KEEP=0
ENGINE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug)   PROFILE="debug"; shift ;;
        --keep)    KEEP=1; shift ;;
        --mfa)     MFA=1; shift ;;
        --out)     OUT="$2"; shift 2 ;;
        --width)   WIDTH="$2"; shift 2 ;;
        --fps)     FPS="$2"; shift 2 ;;
        --engine)  ENGINE="$2"; shift 2 ;;
        -h|--help) sed -n '2,26p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "$OUT" ]]; then
    if [[ $MFA -eq 1 ]]; then
        OUT="$ROOT/docs/assets/mfa-login.gif"
    else
        OUT="$ROOT/docs/assets/login.gif"
    fi
fi

# Ports (must be free)
KC_PORT=18080
VW_PORT=18000
ML_PORT=18443
KC_REALM=test
KC_CLIENT=warden
VW_USER=test
VW_PASS=test
VW_MAIL=test@yopmail.com

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# ---------------------------------------------------------------- prerequisites
say "Checking prerequisites"
command -v openssl >/dev/null || { echo "openssl missing" >&2; exit 1; }
command -v ffmpeg  >/dev/null || { echo "ffmpeg missing"  >&2; exit 1; }
command -v curl    >/dev/null || { echo "curl missing"    >&2; exit 1; }
command -v node    >/dev/null || { echo "node missing"    >&2; exit 1; }

if [[ -z "$ENGINE" ]]; then
    for candidate in docker podman; do
        if command -v "$candidate" >/dev/null 2>&1 && "$candidate" info >/dev/null 2>&1; then
            ENGINE="$candidate"; break
        fi
    done
fi
[[ -n "$ENGINE" ]] || { echo "no working container engine (docker or podman) found" >&2; exit 1; }
echo "  engine: $ENGINE"
echo "  ports : $KC_PORT (keycloak) $VW_PORT (vaultwarden) $ML_PORT (masterless)"

# ------------------------------------------------------------------- containers
KC_CT="vwml-demo-kc"
VW_CT="vwml-demo-vw"
MP_CT="vwml-demo-mailpit"

cleanup_containers() {
    "$ENGINE" rm -f "$KC_CT" "$VW_CT" "$MP_CT" >/dev/null 2>&1 || true
}

cleanup() {
    local code=$?
    if [[ $KEEP -eq 0 ]]; then
        if [[ "${ML_PID:-}" != "" ]]; then kill "$ML_PID" >/dev/null 2>&1 || true; fi
        cleanup_containers
    fi
    exit $code
}
trap cleanup EXIT

# ---------------------------------------------------------------- key material
say "Generating RSA + TLS material in $WORK"
mkdir -p "$WORK/keys" "$WORK/vwdata" "$WORK/data" "$WORK/video"
chmod 700 "$WORK"

if [[ ! -f "$WORK/vwdata/rsa_key.pem" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/vwdata/rsa_key.pem"
    openssl pkey -in "$WORK/vwdata/rsa_key.pem" -pubout -out "$WORK/vwdata/rsa_key.pub.pem"
fi
cp -f "$WORK/vwdata/rsa_key.pub.pem" "$WORK/keys/vw_rsa_key.pub.pem"

if [[ ! -f "$WORK/keys/rsa_private.pem" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/keys/rsa_private.pem"
    openssl pkey -in "$WORK/keys/rsa_private.pem" -pubout -out "$WORK/keys/rsa_public.pem"
fi

if [[ ! -f "$WORK/keys/tls.crt" ]]; then
    openssl req -x509 -newkey rsa:2048 -keyout "$WORK/keys/tls.key" -out "$WORK/keys/tls.crt" \
        -days 30 -nodes -subj "/CN=127.0.0.1" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
fi
chmod 644 "$WORK/keys/"* "$WORK/vwdata/rsa_key"*

# ---------------------------------------------------------------- masterless binary
BIN="$ROOT/target/$PROFILE/vaultwarden-masterless"
# Rebuild when the source moved: filming a stale binary would "verify" code that
# is no longer in the tree — the one mistake this script must not make.
if [[ -x "$BIN" ]] && [[ -n "$(find "$ROOT/src" "$ROOT/Cargo.toml" -newer "$BIN" -print -quit)" ]]; then
    say "Source is newer than $BIN — rebuilding"
    rm -f "$BIN"
fi
if [[ ! -x "$BIN" ]]; then
    say "Building vaultwarden-masterless ($PROFILE)"
    if [[ "$PROFILE" == "release" ]]; then
        (cd "$ROOT" && cargo build --release)
    else
        (cd "$ROOT" && cargo build)
    fi
fi
[[ -x "$BIN" ]] || { echo "binary not found at $BIN" >&2; exit 1; }

# ------------------------------------------------------------------- keycloak
say "Starting Keycloak on :$KC_PORT"
cleanup_containers
rm -f "$WORK/data/masterless.sqlite" "$WORK/vwdata/db.sqlite3"*
"$ENGINE" run -d --name "$KC_CT" --network=host \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
    -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    -e KEYCLOAK_ADMIN=admin \
    -e KEYCLOAK_ADMIN_PASSWORD=admin \
    quay.io/keycloak/keycloak:26.3.4 start-dev --http-port="$KC_PORT" >/dev/null

for _ in $(seq 1 90); do
    curl -fs "http://127.0.0.1:$KC_PORT/realms/master" >/dev/null 2>&1 && break
    sleep 2
done
curl -fs "http://127.0.0.1:$KC_PORT/realms/master" >/dev/null || {
    "$ENGINE" logs --tail 40 "$KC_CT" >&2; echo "Keycloak did not start" >&2; exit 1; }

say "Configuring realm '$KC_REALM', client '$KC_CLIENT', user '$VW_USER'"
"$ENGINE" run --rm --network=host --entrypoint /bin/bash \
    -v "$SCRIPT_DIR/compose/keycloak/setup.sh:/tmp/setup.sh:ro" \
    -e TEST_REALM="$KC_REALM" -e DUMMY_REALM=dummy \
    -e KC_HTTP_HOST=127.0.0.1 -e KC_HTTP_PORT="$KC_PORT" \
    -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
    -e TEST_USER="$VW_USER" -e TEST_USER_PASSWORD="$VW_PASS" -e TEST_USER_MAIL="$VW_MAIL" \
    -e SSO_CLIENT_ID="$KC_CLIENT" -e SSO_CLIENT_SECRET=warden \
    -e DOMAIN="https://127.0.0.1:$ML_PORT" -e ROCKET_PORT="$VW_PORT" \
    quay.io/keycloak/keycloak:26.3.4 /tmp/setup.sh >/dev/null

# ------------------------------------------------------------------- mailpit
# SMTP sink for the demo stack. Capturing mail lets the MFA scenario read
# Vaultwarden's email verification code (the first step to enable 2FA for a
# Key Connector account) and keeps the login flow free of any real email.
say "Starting Mailpit HTTP :8025 / SMTP :1025"
"$ENGINE" run -d --name "$MP_CT" --network=host \
    docker.io/axllent/mailpit:latest >/dev/null
for _ in $(seq 1 30); do
    curl -fs "http://127.0.0.1:8025/api/v1/info" >/dev/null 2>&1 && break
    sleep 1
done
curl -fs "http://127.0.0.1:8025/api/v1/info" >/dev/null || {
    "$ENGINE" logs --tail 40 "$MP_CT" >&2; echo "Mailpit did not start" >&2; exit 1; }

# ------------------------------------------------------------------- vaultwarden
say "Starting Vaultwarden on :$VW_PORT"
"$ENGINE" run -d --name "$VW_CT" --network=host \
    -e DOMAIN="https://127.0.0.1:$ML_PORT" \
    -e ADMIN_TOKEN=demo-admin-token \
    -e ROCKET_ADDRESS=0.0.0.0 -e ROCKET_PORT="$VW_PORT" \
    -e LOG_LEVEL=info \
    -e I_REALLY_WANT_VOLATILE_STORAGE=true \
    -e SSO_ENABLED=true -e SSO_ONLY="${SSO_ONLY:-true}" \
    -e SSO_CLIENT_ID="$KC_CLIENT" -e SSO_CLIENT_SECRET=warden \
    -e SSO_AUTHORITY="http://127.0.0.1:$KC_PORT/realms/$KC_REALM" \
    -e SMTP_HOST=127.0.0.1 -e SMTP_PORT=1025 -e SMTP_SECURITY=off \
    -e "SMTP_FROM=cofre@notify.test" -e SMTP_FROM_NAME=Cofre \
    -v "$WORK/vwdata:/data" \
    docker.io/vaultwarden/server:1.37.5 >/dev/null

for _ in $(seq 1 60); do
    curl -fs "http://127.0.0.1:$VW_PORT/alive" >/dev/null 2>&1 && break
    sleep 1
done
curl -fs "http://127.0.0.1:$VW_PORT/alive" >/dev/null || {
    "$ENGINE" logs --tail 40 "$VW_CT" >&2; echo "Vaultwarden did not start" >&2; exit 1; }

# ------------------------------------------------------------------- masterless
say "Starting vaultwarden-masterless on :$ML_PORT (TLS)"
HOST=0.0.0.0 PORT="$ML_PORT" \
VAULTWARDEN_URL="http://127.0.0.1:$VW_PORT" \
VAULTWARDEN_RSA_PUBLIC_KEY_FILE="$WORK/keys/vw_rsa_key.pub.pem" \
RSA_PRIVATE_KEY_FILE="$WORK/keys/rsa_private.pem" \
RSA_PUBLIC_KEY_FILE="$WORK/keys/rsa_public.pem" \
DATABASE_PATH="$WORK/data/masterless.sqlite" \
PROXY_ENABLED=true \
USER_KEYS_URL="https://127.0.0.1:$ML_PORT" \
DOMAIN="https://127.0.0.1:$ML_PORT" \
TLS_CERT_FILE="$WORK/keys/tls.crt" \
TLS_KEY_FILE="$WORK/keys/tls.key" \
AUTO_SSO_ENABLED="${AUTO_SSO_ENABLED:-true}" \
AUTO_SSO_IDENTIFIER="${AUTO_SSO_IDENTIFIER:-vaultwarden}" \
SSO_EMAIL_HINT=true \
VW_DATABASE_URL="$WORK/vwdata/db.sqlite3" \
LOG_LEVEL=info \
"$BIN" > "$WORK/masterless.log" 2>&1 &
ML_PID=$!

for _ in $(seq 1 60); do
    curl -fsk "https://127.0.0.1:$ML_PORT/alive" >/dev/null 2>&1 && break
    sleep 1
done
curl -fsk "https://127.0.0.1:$ML_PORT/alive" >/dev/null || {
    tail -40 "$WORK/masterless.log" >&2; echo "masterless did not start" >&2; exit 1; }

# ------------------------------------------------------------------- playwright
say "Preparing Playwright (Chromium + its ffmpeg)"
[[ -d node_modules ]] || bun install >/dev/null

# Only download what is missing: `playwright install` re-downloads (~180 MB) when
# its marker is off, and it can sit in the CDN for minutes on a slow link.
if ! compgen -G "$HOME/.cache/ms-playwright/chromium-*" >/dev/null; then
    timeout 600 bunx playwright install chromium || true
fi

# Playwright's bundled ffmpeg is a static build that segfaults on recent distros
# (Fedora 44 / Nobara), and when it does, video recording writes *no file at all*
# without reporting anything. Fall back to the system ffmpeg: the command line
# Playwright uses is plain image2pipe → VP8.
PW_FFMPEG="$HOME/.cache/ms-playwright/ffmpeg-1011/ffmpeg-linux"
if ! "$PW_FFMPEG" -version >/dev/null 2>&1; then
    # No download attempt here: the same CDN round-trip can hang, and the system
    # binary is a drop-in replacement for the image2pipe → VP8 command line.
    echo "  bundled ffmpeg unusable; linking $(command -v ffmpeg) instead"
    mkdir -p "$(dirname "$PW_FFMPEG")"
    ln -sf "$(command -v ffmpeg)" "$PW_FFMPEG"
fi

if [[ $MFA -eq 1 ]]; then
    # The MFA scenario enables 2FA itself through the settings UI; it only needs
    # the account to exist first (not filmed).
    say "Seeding the account for the MFA scenario"
    DOMAIN="https://127.0.0.1:$ML_PORT" \
    TEST_USER="$VW_USER" TEST_USER_PASSWORD="$VW_PASS" TEST_USER_MAIL="$VW_MAIL" \
    bunx playwright test --config playwright.demo.config.ts 01-seed.spec.ts --reporter=list >/dev/null
    rm -rf "$WORK/video"
    set +e
    DOMAIN="https://127.0.0.1:$ML_PORT" \
    TEST_USER="$VW_USER" TEST_USER_PASSWORD="$VW_PASS" TEST_USER_MAIL="$VW_MAIL" \
    bunx playwright test --config playwright.demo.config.ts 03-remember-device.spec.ts --output "$WORK/video"
    PW_EXIT=$?
    set -e
else
    rm -rf "$WORK/video"
    set +e
    DOMAIN="https://127.0.0.1:$ML_PORT" \
    TEST_USER="$VW_USER" TEST_USER_PASSWORD="$VW_PASS" TEST_USER_MAIL="$VW_MAIL" \
    bunx playwright test --config playwright.demo.config.ts 01-seed.spec.ts 02-login.spec.ts --output "$WORK/video"
    PW_EXIT=$?
    set -e
fi

if [[ $PW_EXIT -ne 0 ]]; then
    echo "Playwright exited $PW_EXIT — service logs follow" >&2
    tail -30 "$WORK/masterless.log" >&2 || true
    exit "$PW_EXIT"
fi

VIDEO="$(find "$WORK/video" -name '*.webm' | head -1)"
[[ -n "$VIDEO" ]] || { echo "no video recorded" >&2; exit 1; }
echo "  video: $VIDEO ($(du -h "$VIDEO" | cut -f1))"

# ------------------------------------------------------------------------ gif
say "Converting to GIF ($WIDTH px, ${FPS} fps) -> $OUT"
mkdir -p "$(dirname "$OUT")"
FFMPEG_FILTER="fps=$FPS,scale=$WIDTH:-2:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=192:stats_mode=diff[p];[s1][p]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle"
ffmpeg -y -loglevel error -ss 0.4 -i "$VIDEO" -vf "$FFMPEG_FILTER" -loop 0 "$OUT"

echo
echo "GIF: $OUT ($(du -h "$OUT" | cut -f1))"
if [[ $KEEP -eq 1 ]]; then
    echo "Stack left running (masterless pid $ML_PID). Keycloak: http://127.0.0.1:$KC_PORT  Vault: https://127.0.0.1:$ML_PORT"
else
    echo "Stack torn down."
fi