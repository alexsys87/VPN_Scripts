#!/usr/bin/env bash
#
# deploy-hysteria2.sh — one-command Hysteria2 deploy (QUIC/UDP, HTTP/3 masquerade),
# designed to run SIDE BY SIDE with Xray VLESS+REALITY (deploy-xray.sh, TCP 443)
# and TrustTunnel (deploy-trusttunnel.sh, TCP+UDP 8443).
#
# Installs Hysteria2, generates users/passwords and a TLS certificate, writes a
# hardened config, a systemd unit and firewall rules (UDP), optionally sets up
# UDP port hopping, runs an end-to-end self-test with the hysteria binary in
# client mode and prints ready-to-use hysteria2:// links (also saved to
# <workdir>/links.txt).
#
# Usage:
#   bash deploy-hysteria2.sh [options]
#
# Options:
#   --port PORT       UDP listen port (default: 443 — free, Xray only uses TCP 443)
#   --ip IP           public IP to advertise (default: from Xray links, else autodetect)
#   --clients N       number of users to create (default: 3)
#   --name PREFIX     user/label prefix (default: hy2)
#   --domain DOMAIN   Let's Encrypt cert for DOMAIN (certbot standalone on 80/tcp;
#                     may be the same domain TrustTunnel uses). Default: self-signed
#   --email EMAIL     ACME account e-mail for --domain (optional)
#   --hostname HOST   SNI / name in the self-signed cert (default: Xray's mask domain,
#                     else www.bing.com)
#   --cert FILE --key FILE
#                     use an existing certificate chain + private key
#   --masq URL        site proxied for non-Hysteria HTTP/3 visitors
#                     (default: https://<hostname>/ for self-signed, https://www.bing.com/ otherwise)
#   --obfs            enable Salamander obfuscation (hides QUIC entirely, but disables
#                     the HTTP/3 masquerade and needs a client that supports it)
#   --hop RANGE       UDP port hopping, e.g. 20000-50000 (iptables/nft REDIRECT to PORT)
#   --bin PATH        use a local hysteria binary instead of downloading
#   --workdir DIR     where to store links.txt + backups (default: /root/hysteria2-deploy)
#   --force           regenerate users/passwords/obfs key/self-signed cert (reset)
#   --uninstall       remove Hysteria2 only (Xray and TrustTunnel stay untouched)
#   --check           diagnose the running setup (incl. a live tunnel test and the
#                     health of Xray/TrustTunnel), no changes
#   --fix             diagnose, then auto-repair what is safely fixable (restart the service,
#                     re-apply hardening, firewall and port hopping, renew an expiring LE
#                     cert) and re-check; never rewrites the config or rotates passwords
#   --no-harden       skip network hardening (UDP buffers / MTU probing / MSS clamp)
#   --skip-test       do not run the end-to-end self-test
#   --no-sub          do not publish subscriptions (remembered; --sub turns them back on)
#   --sub-port PORT   TCP port of the subscription server vpn-sub (default: 2096)
#   --sub-domain DOMAIN
#                     serve subscriptions over HTTPS for DOMAIN, with its Let's Encrypt
#                     certificate from /etc/letsencrypt/live/DOMAIN (e.g. the --domain of
#                     this script) or with --sub-cert/--sub-key
#   --sub-cert FILE --sub-key FILE
#                     certificate chain + key for --sub-domain
#   --dry-run         generate config + links, do not touch the system
#   -h, --help        show this help
#
# Notes:
#   * Coexistence: Xray's ports (from /usr/local/etc/xray/config.json) and TrustTunnel's
#     port (from /opt/trusttunnel/.deploy-state) are refused, the hop range may not cover
#     any listening UDP port, and the masquerade never listens on TCP (TCP 443 is Xray's).
#     Every rule added here is tagged "hysteria" and only those are removed on --uninstall.
#   * Idempotent by default: re-running REUSES users, passwords, obfs key, hostname and
#     certificate, so links stay valid. Use --force to rotate everything.
#   * Self-signed certs are pinned in the link (insecure=1 + pinSHA256), so the client
#     still verifies the server. Clients without pinSHA256 support fall back to insecure.
#   * Subscriptions (on by default): a small service, vpn-sub (python3, tcp/2096),
#     serves one URL per user, /sub/<token>, as a base64 link list (v2rayN, v2rayNG,
#     Hiddify, Happ, Streisand, Shadowrocket, NekoBox...), a Clash Meta (mihomo)
#     profile or a sing-box profile (by ?format= or the app's User-Agent), with port
#     hopping, obfs and the certificate pin. The URLs are saved to
#     <workdir>/subscriptions.txt and survive re-runs and --force. deploy-xray.sh
#     publishes into the same service: subscription N carries both protocols.
#   * Hardening uses the same sysctl values as the other two scripts (no conflicts).
#   * Tested on Debian 11/12 and Ubuntu 20.04/22.04/24.04 (systemd), amd64 / arm64.
#
set -euo pipefail

# ---------- defaults ----------
PORT="443"
PUB_IP=""
NCLIENTS="3"
NAME="hy2"
DOMAIN=""
EMAIL=""
HY_HOST=""
CERT_IN=""
KEY_IN=""
MASQ=""
OBFS="0"
HOP=""
XBIN=""
WORKDIR="/root/hysteria2-deploy"
DRY_RUN="0"
FORCE="0"
UNINSTALL="0"
CHECK="0"
FIX="0"
HARDEN="1"
SKIP_TEST="0"
PORT_SET="0"
HOP_SET="0"
HY_VERSION="${HY_VERSION:-2.14.0}"
SUB="1"
SUB_SET=""
SUB_PORT="2096"
SUB_PORT_SET="0"
SUB_DOMAIN=""
SUB_CERT=""
SUB_KEY=""
VSUB_SELF_PROTO="udp"   # our VPN port is UDP: the same TCP number is fine for vpn-sub

HY_BIN="/usr/local/bin/hysteria"
CONF_DIR="/etc/hysteria"
CFG="$CONF_DIR/config.yaml"
STATE_FILE="$CONF_DIR/.deploy-state"
UNIT_NAME="hysteria-server"
UNIT_FILE="/etc/systemd/system/${UNIT_NAME}.service"
SYSCTL_FILE="/etc/sysctl.d/99-hysteria-hardening.conf"
LE_HOOK="/etc/letsencrypt/renewal-hooks/deploy/hysteria.sh"
SVC_USER="hysteria"
FW_TAG="hysteria"
FW_TAG_ACME="hysteria-acme"
FW_TAG_HOP="hysteria-hop"
XRAY_CFG="/usr/local/etc/xray/config.json"
XRAY_WORKDIR="/root/xray-deploy"
TT_STATE="/opt/trusttunnel/.deploy-state"

# ---------- helpers ----------
log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

TMPDIRS=()
cleanup_tmp() {
  local d
  if [ "${#TMPDIRS[@]}" -gt 0 ]; then
    for d in "${TMPDIRS[@]}"; do
      [ -n "$d" ] && [ -d "$d" ] && rm -rf "$d" || true
    done
  fi
  return 0
}
mktmp() { local d; d="$(mktemp -d)"; TMPDIRS+=("$d"); printf '%s' "$d"; }
trap cleanup_tmp EXIT

usage() { awk 'NR>1 && /^#/ {sub(/^# ?/,""); print; next} NR>1 {exit}' "$0"; exit 0; }
in_list() { local x="$1" e; shift; for e in "$@"; do [ "$e" = "$x" ] && return 0; done; return 1; }

# ---------- parse args ----------
while [ $# -gt 0 ]; do
  case "$1" in
    --port)      PORT="$2"; PORT_SET="1"; shift 2 ;;
    --ip)        PUB_IP="$2"; shift 2 ;;
    --clients)   NCLIENTS="$2"; shift 2 ;;
    --name)      NAME="$2"; shift 2 ;;
    --domain)    DOMAIN="$2"; shift 2 ;;
    --email)     EMAIL="$2"; shift 2 ;;
    --hostname)  HY_HOST="$2"; shift 2 ;;
    --cert)      CERT_IN="$2"; shift 2 ;;
    --key)       KEY_IN="$2"; shift 2 ;;
    --masq)      MASQ="$2"; shift 2 ;;
    --obfs)      OBFS="1"; shift ;;
    --hop)       HOP="$2"; HOP_SET="1"; shift 2 ;;
    --bin)       XBIN="$2"; shift 2 ;;
    --workdir)   WORKDIR="$2"; shift 2 ;;
    --force)     FORCE="1"; shift ;;
    --uninstall) UNINSTALL="1"; shift ;;
    --check)     CHECK="1"; shift ;;
    --fix)       FIX="1"; shift ;;
    --no-harden) HARDEN="0"; shift ;;
    --skip-test) SKIP_TEST="1"; shift ;;
    --no-sub)    SUB="0"; SUB_SET="0"; shift ;;
    --sub)       SUB="1"; SUB_SET="1"; shift ;;
    --sub-port)  SUB_PORT="$2"; SUB_PORT_SET="1"; shift 2 ;;
    --sub-domain) SUB_DOMAIN="$2"; shift 2 ;;
    --sub-cert)  SUB_CERT="$2"; shift 2 ;;
    --sub-key)   SUB_KEY="$2"; shift 2 ;;
    --dry-run)   DRY_RUN="1"; shift ;;
    -h|--help)   usage ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"
case "$NCLIENTS" in ''|*[!0-9]*) die "--clients must be a number" ;; esac
[ "$NCLIENTS" -ge 1 ] || die "--clients must be >= 1"
case "$PORT" in ''|*[!0-9]*) die "--port must be a number" ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port out of range"
case "$NAME" in ''|*[!A-Za-z0-9_-]*) die "--name may only contain A-Z a-z 0-9 _ -" ;; esac
if [ -n "$HOP" ]; then
  case "$HOP" in *[!0-9-]*|*-*-*|-*|*-) die "--hop must look like 20000-50000" ;; esac
  case "$HOP" in *-*) ;; *) die "--hop must look like 20000-50000" ;; esac
  HOP_LO="${HOP%-*}"; HOP_HI="${HOP#*-}"
  [ "$HOP_LO" -ge 1024 ] && [ "$HOP_HI" -le 65535 ] && [ "$HOP_LO" -lt "$HOP_HI" ] \
    || die "--hop range must be within 1024-65535 and LOW < HIGH"
fi
if [ -n "$CERT_IN$KEY_IN" ]; then
  [ -n "$CERT_IN" ] && [ -n "$KEY_IN" ] || die "--cert and --key must be given together"
  [ -z "$DOMAIN" ] || die "--domain and --cert/--key are mutually exclusive"
  [ -n "$HY_HOST" ] || die "--cert/--key need --hostname (the name in the certificate)"
fi
[ -z "$EMAIL" ] || [ -n "$DOMAIN" ] || die "--email only makes sense with --domain"

CERT_MODE="self-signed"
[ -n "$DOMAIN" ] && { CERT_MODE="letsencrypt"; HY_HOST="$DOMAIN"; }
[ -n "$CERT_IN" ] && CERT_MODE="provided"

# ---------- state of a previous install ----------
ST_CERT_MODE=""; ST_DOMAIN=""; ST_HOST=""; ST_WORKDIR=""; ST_HOP=""; ST_OBFS=""; ST_MASQ=""; ST_SUB=""
load_state() {
  [ -f "$STATE_FILE" ] || return 1
  local k v
  while IFS='=' read -r k v; do
    case "$k" in
      PORT)      [ "$PORT_SET" = "1" ] || PORT="$v" ;;
      CERT_MODE) ST_CERT_MODE="$v" ;;
      DOMAIN)    ST_DOMAIN="$v" ;;
      HOST)      ST_HOST="$v" ;;
      WORKDIR)   ST_WORKDIR="$v" ;;
      HOP)       ST_HOP="$v" ;;
      OBFS)      ST_OBFS="$v" ;;
      MASQ)      ST_MASQ="$v" ;;
      SUB)       ST_SUB="$v" ;;
    esac
  done < "$STATE_FILE"
  return 0
}
load_state || true

# a plain re-run keeps the previous choices (cert mode, hop range, obfs, masquerade)
if [ "$CERT_MODE" = "self-signed" ] && [ -z "$HY_HOST" ]; then
  case "$ST_CERT_MODE" in
    letsencrypt) [ -n "$ST_DOMAIN" ] && { CERT_MODE="letsencrypt"; DOMAIN="$ST_DOMAIN"; HY_HOST="$DOMAIN"; } ;;
    provided)    CERT_MODE="provided"; HY_HOST="$ST_HOST" ;;
    self-signed) HY_HOST="$ST_HOST" ;;
  esac
fi
if [ "$HOP_SET" = "0" ] && [ -n "$ST_HOP" ]; then HOP="$ST_HOP"; HOP_LO="${HOP%-*}"; HOP_HI="${HOP#*-}"; fi
[ "$OBFS" = "0" ] && [ "$ST_OBFS" = "1" ] && OBFS="1"
[ -z "$MASQ" ] && [ -n "$ST_MASQ" ] && MASQ="$ST_MASQ"
[ -z "$SUB_SET" ] && [ "$ST_SUB" = "0" ] && SUB="0"   # --no-sub is remembered

# ---------- prerequisites ----------
ensure_prereqs() {
  local need=""
  command -v curl    >/dev/null 2>&1 || need="$need curl"
  command -v python3 >/dev/null 2>&1 || need="$need python3"
  command -v openssl >/dev/null 2>&1 || need="$need openssl"
  command -v ss      >/dev/null 2>&1 || need="$need iproute2"
  if [ "$CERT_MODE" = "letsencrypt" ]; then
    command -v certbot >/dev/null 2>&1 || need="$need certbot"
  fi
  if [ -n "$need" ]; then
    log "installing prerequisites:$need"
    apt-get update -qq
    # shellcheck disable=SC2086
    apt-get install -y -qq $need ca-certificates
  fi
  command -v qrencode >/dev/null 2>&1 || apt-get install -y -qq qrencode >/dev/null 2>&1 || true
}

# ---------- detect public IP ----------
detect_ip() {
  local ip u
  if [ -f "$XRAY_WORKDIR/links.txt" ]; then
    ip="$(sed -n '1s/^vless:\/\/[^@]*@\([^:]*\):.*/\1/p' "$XRAY_WORKDIR/links.txt" 2>/dev/null || true)"
    case "$ip" in *.*.*.*) echo "$ip"; return 0 ;; esac
  fi
  for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(curl -fsS --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')" || true
    case "$ip" in
      *[!0-9a-fA-F:.]*|"") continue ;;
      *.*|*:*) echo "$ip"; return 0 ;;
    esac
  done
  return 1
}

# ---------- coexistence with Xray / TrustTunnel ----------
xray_ports() {
  [ -f "$XRAY_CFG" ] || return 0
  python3 - "$XRAY_CFG" <<'PY' 2>/dev/null || true
import json, sys
try:
    for ib in json.load(open(sys.argv[1])).get("inbounds", []):
        if ib.get("port") is not None:
            print(ib["port"])
except Exception:
    pass
PY
}
xray_sni() {
  [ -f "$XRAY_CFG" ] || return 0
  python3 - "$XRAY_CFG" <<'PY' 2>/dev/null || true
import json, sys
try:
    print(json.load(open(sys.argv[1]))["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"][0])
except Exception:
    pass
PY
}
tt_port() { [ -f "$TT_STATE" ] && sed -n 's/^PORT=//p' "$TT_STATE" | head -n1 || true; }

port_owners() {   # port_owners t|u PORT -> process names listening there
  local out
  out="$(ss -H "-l${1}np" 2>/dev/null || true)"
  awk -v p=":$2" '$4 ~ p"$"' <<<"$out" \
    | grep -o 'users:(("[^"]*"' | sed 's/users:(("//' | sort -u | tr '\n' ' ' || true
}

XRAY_PORTS=""; TT_PORT=""; XRAY_WAS_ACTIVE="0"; TT_WAS_ACTIVE="0"
check_coexistence() {
  XRAY_PORTS="$(xray_ports | tr '\n' ' ')"
  TT_PORT="$(tt_port)"
  [ -n "$XRAY_PORTS" ] && log "Xray detected (tcp ports: ${XRAY_PORTS% }) — will not be touched"
  [ -n "$TT_PORT" ]    && log "TrustTunnel detected (tcp+udp port: $TT_PORT) — will not be touched"
  systemctl is-active --quiet xray 2>/dev/null && XRAY_WAS_ACTIVE="1"
  systemctl is-active --quiet trusttunnel 2>/dev/null && TT_WAS_ACTIVE="1"

  [ -n "$TT_PORT" ] && [ "$TT_PORT" = "$PORT" ] && die "udp/$PORT belongs to TrustTunnel; pick another --port"
  local o; o="$(port_owners u "$PORT")"
  if [ -n "$o" ] && ! grep -q "hysteria" <<<"$o"; then
    die "udp/$PORT is busy ($o); pick another --port"
  fi
  if [ -n "$HOP" ]; then
    [ "$PORT" -ge "$HOP_LO" ] && [ "$PORT" -le "$HOP_HI" ] && die "--hop range must not include the listen port $PORT"
    if [ -n "$TT_PORT" ] && [ "$TT_PORT" -ge "$HOP_LO" ] && [ "$TT_PORT" -le "$HOP_HI" ]; then
      die "--hop $HOP covers TrustTunnel's udp/$TT_PORT; choose another range"
    fi
    # no listening UDP socket may fall into the range (it would be hijacked by REDIRECT)
    local busy
    busy="$(ss -H -lun 2>/dev/null | awk -v lo="$HOP_LO" -v hi="$HOP_HI" '
      { n=split($4,a,":"); p=a[n]+0; if (p>=lo && p<=hi) print p }' | sort -un | tr '\n' ' ' || true)"
    [ -z "$busy" ] || die "--hop $HOP covers listening UDP port(s): $busy"
  fi
  if [ "$CERT_MODE" = "letsencrypt" ]; then
    o="$(port_owners t 80)"
    [ -z "$o" ] || die "port 80/tcp is busy ($o): certbot standalone needs it. Use --cert/--key instead"
  fi
}

verify_neighbours() {
  local rc=0
  if [ "$XRAY_WAS_ACTIVE" = "1" ]; then
    if systemctl is-active --quiet xray 2>/dev/null; then log "Xray still active (untouched)"
    else warn "Xray was active but is NOT now: journalctl -u xray -n 50"; rc=1; fi
  fi
  if [ "$TT_WAS_ACTIVE" = "1" ]; then
    if systemctl is-active --quiet trusttunnel 2>/dev/null; then log "TrustTunnel still active (untouched)"
    else warn "TrustTunnel was active but is NOT now: journalctl -u trusttunnel -n 50"; rc=1; fi
  fi
  return "$rc"
}

# ---------- install hysteria ----------
hy_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "unsupported CPU $(uname -m)" ;;
  esac
}

install_hy() {
  if [ -n "$XBIN" ]; then
    [ -x "$XBIN" ] || die "--bin $XBIN is not executable"
    install -m 0755 "$XBIN" "$HY_BIN"
  elif [ -x "$HY_BIN" ] && "$HY_BIN" version 2>/dev/null | grep -q "v${HY_VERSION}" && [ "$FORCE" != "1" ]; then
    log "Hysteria v${HY_VERSION} already installed"
  else
    local arch tmp
    arch="$(hy_arch)" || exit 1
    tmp="$(mktmp)"
    log "downloading Hysteria v${HY_VERSION} (${arch})"
    curl -fsSL -o "$tmp/hysteria" \
      "https://github.com/apernet/hysteria/releases/download/app/v${HY_VERSION}/hysteria-linux-${arch}"
    install -m 0755 "$tmp/hysteria" "$HY_BIN"
  fi
  "$HY_BIN" version 2>/dev/null | grep -i '^version' || true
}

ensure_user() {
  id "$SVC_USER" >/dev/null 2>&1 && return 0
  useradd --system --no-create-home --home-dir /var/lib/hysteria \
    --shell /usr/sbin/nologin "$SVC_USER" 2>/dev/null \
    || useradd -r -M -d /var/lib/hysteria -s /usr/sbin/nologin "$SVC_USER"
  log "created system user $SVC_USER"
}

# ---------- generators ----------
gen_secret() { python3 -c 'import secrets,string;a=string.ascii_letters+string.digits;print("".join(secrets.choice(a) for _ in range(24)))'; }

# ---------- reuse existing config ----------
EXIST_USERS=(); EXIST_PASSES=(); EXIST_OBFS_PW=""
load_existing() {
  [ -f "$CFG" ] || return 1
  local out u p
  out="$(python3 - "$CFG" <<'PY'
import json, re, sys
t = open(sys.argv[1]).read()
m = re.search(r'^obfs:.*?^\s+password:\s*(".*?")\s*$', t, re.S | re.M)
print(json.loads(m.group(1)) if m else "")
blk = re.search(r'^\s+userpass:\s*\n((?:\s{4,}".*\n)+)', t, re.M)
if blk:
    for line in blk.group(1).splitlines():
        mm = re.match(r'\s+(".*?")\s*:\s*(".*?")\s*$', line)
        if mm:
            print(json.loads(mm.group(1)) + "\t" + json.loads(mm.group(2)))
PY
)" || return 1
  EXIST_OBFS_PW="$(printf '%s\n' "$out" | sed -n '1p')"
  while IFS=$'\t' read -r u p; do
    [ -n "$u" ] || continue
    EXIST_USERS+=("$u"); EXIST_PASSES+=("$p")
  done < <(printf '%s\n' "$out" | sed -n '2,$p')
  [ "${#EXIST_USERS[@]}" -gt 0 ]
}

build_users() {
  USERS=(); PASSES=()
  local i
  if [ "$FORCE" != "1" ] && [ "${#EXIST_USERS[@]}" -gt 0 ]; then
    for i in "${!EXIST_USERS[@]}"; do
      [ "${#USERS[@]}" -ge "$NCLIENTS" ] && break
      USERS+=("${EXIST_USERS[$i]}"); PASSES+=("${EXIST_PASSES[$i]}")
    done
  fi
  local n=$(( ${#USERS[@]} + 1 )) cand
  while [ "${#USERS[@]}" -lt "$NCLIENTS" ]; do
    cand="${NAME}-${n}"
    while in_list "$cand" "${USERS[@]}"; do n=$((n+1)); cand="${NAME}-${n}"; done
    USERS+=("$cand"); PASSES+=("$(gen_secret)")
    n=$((n+1))
  done
  OBFS_PW=""
  if [ "$OBFS" = "1" ]; then
    if [ "$FORCE" != "1" ] && [ -n "$EXIST_OBFS_PW" ]; then OBFS_PW="$EXIST_OBFS_PW"; else OBFS_PW="$(gen_secret)"; fi
  fi
}

# ---------- certificates ----------
cert_selfsigned() {
  local dir="$1" c k
  c="$dir/cert.pem"; k="$dir/key.pem"
  mkdir -p "$dir"
  if [ "$FORCE" != "1" ] && [ -f "$c" ] && [ -f "$k" ] \
     && openssl x509 -in "$c" -noout -checkend 2592000 >/dev/null 2>&1 \
     && openssl x509 -in "$c" -noout -text 2>/dev/null | grep -q "DNS:${HY_HOST}"; then
    log "reusing self-signed certificate for $HY_HOST"
  else
    log "generating self-signed certificate for $HY_HOST (ECDSA P-256, 10 years)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$k" -out "$c" -days 3650 -subj "/CN=${HY_HOST}" \
      -addext "subjectAltName=DNS:${HY_HOST}" >/dev/null 2>&1 \
      || die "openssl failed to create a self-signed certificate"
  fi
  CERT_PATH="$c"; KEY_PATH="$k"
}

cert_provided() {
  local dir="$1"
  mkdir -p "$dir"
  if [ -z "$CERT_IN" ]; then
    [ -f "$dir/cert.pem" ] && [ -f "$dir/key.pem" ] \
      || die "previous install used --cert/--key but the files are gone; pass them again"
    log "reusing provided certificate for $HY_HOST"
  else
    [ -r "$CERT_IN" ] && [ -r "$KEY_IN" ] || die "cannot read --cert/--key"
    install -m 0640 "$CERT_IN" "$dir/cert.pem"
    install -m 0640 "$KEY_IN"  "$dir/key.pem"
    log "using provided certificate for $HY_HOST"
  fi
  CERT_PATH="$dir/cert.pem"; KEY_PATH="$dir/key.pem"
}

write_le_hook() {
  mkdir -p "$(dirname "$LE_HOOK")"
  cat > "$LE_HOOK" <<EOF
#!/bin/sh
# installed by deploy-hysteria2.sh — copies the renewed cert for Hysteria2
[ "\${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/${DOMAIN}" ] || exit 0
install -m 0640 -o root -g ${SVC_USER} "\$RENEWED_LINEAGE/fullchain.pem" ${CONF_DIR}/certs/cert.pem
install -m 0640 -o root -g ${SVC_USER} "\$RENEWED_LINEAGE/privkey.pem"   ${CONF_DIR}/certs/key.pem
systemctl restart ${UNIT_NAME} >/dev/null 2>&1 || true
EOF
  chmod 0755 "$LE_HOOK"
}

cert_letsencrypt() {
  local dir="$1" resolved
  resolved="$(python3 -c 'import socket,sys
try: print(" ".join(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1],None,socket.AF_INET)})))
except Exception: print("")' "$DOMAIN")"
  grep -qw -- "$PUB_IP" <<<"$resolved" \
    || die "$DOMAIN resolves to '${resolved:-nothing}', not $PUB_IP — fix the A record first"
  fw_allow tcp 80 "$FW_TAG_ACME"
  local acct=(--register-unsafely-without-email)
  [ -n "$EMAIL" ] && acct=(-m "$EMAIL")
  log "requesting Let's Encrypt certificate for $DOMAIN (certbot standalone on :80)"
  certbot certonly --standalone --non-interactive --agree-tos "${acct[@]}" \
    --keep-until-expiring --key-type ecdsa -d "$DOMAIN" >/dev/null \
    || die "certbot failed for $DOMAIN (is 80/tcp reachable from the Internet?)"
  write_le_hook
  mkdir -p "$dir"
  install -m 0640 "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" "$dir/cert.pem"
  install -m 0640 "/etc/letsencrypt/live/$DOMAIN/privkey.pem"   "$dir/key.pem"
  CERT_PATH="$dir/cert.pem"; KEY_PATH="$dir/key.pem"
  log "certificate installed; auto-renewal via certbot.timer + $LE_HOOK"
}

is_self_signed() {   # true if the leaf is self-signed (needs pinning in the client)
  local s i
  s="$(openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject=//')"
  i="$(openssl x509 -in "$1" -noout -issuer  -nameopt RFC2253 2>/dev/null | sed 's/^issuer=//')"
  [ -n "$s" ] && [ "$s" = "$i" ]
}
cert_pin() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; }

# ---------- write config ----------
write_config() {
  local out="$1"
  python3 - "$out" "$PORT" "$CERT_PATH" "$KEY_PATH" "$MASQ" "$OBFS_PW" \
           "${#USERS[@]}" "${USERS[@]}" "${PASSES[@]}" <<'PY'
import json, sys
out, port, cert, key, masq, obfs_pw, n = sys.argv[1:8]
n = int(n); users = sys.argv[8:8+n]; passes = sys.argv[8+n:8+2*n]
q = json.dumps   # JSON strings are valid YAML double-quoted scalars
L = ["# generated by deploy-hysteria2.sh",
     f"listen: {q(':' + port)}", "",
     "tls:", f"  cert: {q(cert)}", f"  key: {q(key)}", ""]
if obfs_pw:
    L += ["obfs:", "  type: salamander", "  salamander:", f"    password: {q(obfs_pw)}", ""]
L += ["auth:", "  type: userpass", "  userpass:"]
L += [f"    {q(u)}: {q(p)}" for u, p in zip(users, passes)]
L += ["",
      "quic:",
      "  initStreamReceiveWindow: 8388608",
      "  maxStreamReceiveWindow: 8388608",
      "  initConnReceiveWindow: 20971520",
      "  maxConnReceiveWindow: 20971520",
      "  maxIdleTimeout: 30s",
      "  maxIncomingStreams: 1024",
      "",
      "ignoreClientBandwidth: false",
      "",
      # block the server's private/loopback networks (explicit CIDRs: no geoip download)
      "acl:",
      "  inline:"] + [f"    - reject({c})" for c in (
          "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
          "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")] + [""]
if not obfs_pw:
    # HTTP/3 visitors that are not Hysteria clients see this site.
    # No listenHTTP/listenHTTPS: TCP 443 belongs to Xray.
    L += ["masquerade:", "  type: proxy", "  proxy:", f"    url: {q(masq)}", "    rewriteHost: true", ""]
open(out, "w").write("\n".join(L))
print(f"  wrote {out} ({n} users{', salamander obfs' if obfs_pw else ''})")
PY
}

fix_perms() {
  chown root:"$SVC_USER" "$CONF_DIR" "$CFG" "$CONF_DIR/certs" "$CONF_DIR"/certs/* 2>/dev/null || true
  chmod 0750 "$CONF_DIR" "$CONF_DIR/certs"
  chmod 0640 "$CFG" "$CONF_DIR"/certs/*
}

write_state() {
  cat > "$STATE_FILE" <<EOF
PORT=$PORT
CERT_MODE=$CERT_MODE
DOMAIN=$DOMAIN
HOST=$HY_HOST
WORKDIR=$WORKDIR
HOP=$HOP
OBFS=$OBFS
MASQ=$MASQ
SUB=$SUB
EOF
  chmod 0600 "$STATE_FILE"
}

# ---------- systemd unit ----------
write_unit() {
  cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Hysteria2 Server
Documentation=https://v2.hysteria.network/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
StateDirectory=hysteria
WorkingDirectory=/var/lib/hysteria
Environment=HYSTERIA_LOG_LEVEL=warn
ExecStart=${HY_BIN} server --disable-update-check -c ${CFG}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
}

# ---------- firewall (tagged rules only) ----------
nft_input_target() {
  command -v nft >/dev/null 2>&1 || return 0
  nft list chains 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]*chain / { chain=$2 }
    /hook input/ { if (!done) { print fam, tbl, chain; done=1 } }'
}
persist_nft() {
  command -v nft >/dev/null 2>&1 || return 0
  nft list ruleset > /etc/nftables.conf 2>/dev/null || return 0
  systemctl enable nftables >/dev/null 2>&1 || true
  log "nft: ruleset saved to /etc/nftables.conf"
}
save_iptables() {
  command -v netfilter-persistent >/dev/null 2>&1 || return 1
  netfilter-persistent save >/dev/null 2>&1 || true
}

fw_allow() {   # fw_allow PROTO PORT TAG
  local proto="$1" port="$2" tag="$3" done_any=0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
    ufw allow "${port}/${proto}" comment "$tag" >/dev/null 2>&1 || ufw allow "${port}/${proto}" >/dev/null 2>&1 || true
    log "ufw: allowed ${port}/${proto}"; done_any=1
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p "$proto" --dport "$port" -m comment --comment "$tag" -j ACCEPT >/dev/null 2>&1 || \
      iptables -I INPUT -p "$proto" --dport "$port" -m comment --comment "$tag" -j ACCEPT
    if save_iptables; then log "iptables: allowed ${proto}/${port} (saved)"
    else log "iptables: allowed ${proto}/${port} (not persisted; install iptables-persistent)"; fi
    done_any=1
  fi
  if [ "$done_any" = "0" ] && command -v nft >/dev/null 2>&1; then
    local tgt fam="" tbl="" chain="" rules
    tgt="$(nft_input_target)"
    [ -n "$tgt" ] && read -r fam tbl chain <<<"$tgt" || true
    if [ -z "$fam" ]; then
      nft add table inet filter 2>/dev/null || true
      nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }' 2>/dev/null || true
      fam=inet; tbl=filter; chain=input
    fi
    rules="$(nft list chain "$fam" "$tbl" "$chain" 2>/dev/null || true)"
    if grep -Eq "${proto} dport ${port} .*comment \"${tag}\"" <<<"$rules"; then
      log "nft: ${proto}/${port} already allowed"
    elif nft add rule "$fam" "$tbl" "$chain" "$proto" dport "$port" accept comment "\"$tag\"" 2>/dev/null; then
      log "nft: allowed ${proto}/${port} in $fam/$tbl/$chain"
    else
      warn "nft: failed to add rule for ${proto}/${port}"
    fi
    persist_nft
  fi
}

open_firewall() { fw_allow udp "$PORT" "$FW_TAG"; }

# UDP port hopping: client picks ports in HOP range, the kernel redirects them to PORT
apply_hop() {
  [ -n "$HOP" ] || return 0
  if command -v iptables >/dev/null 2>&1; then
    iptables -t nat -C PREROUTING -p udp --dport "${HOP_LO}:${HOP_HI}" -m comment --comment "$FW_TAG_HOP" \
      -j REDIRECT --to-ports "$PORT" >/dev/null 2>&1 || \
    iptables -t nat -A PREROUTING -p udp --dport "${HOP_LO}:${HOP_HI}" -m comment --comment "$FW_TAG_HOP" \
      -j REDIRECT --to-ports "$PORT"
    if command -v ip6tables >/dev/null 2>&1; then
      ip6tables -t nat -C PREROUTING -p udp --dport "${HOP_LO}:${HOP_HI}" -m comment --comment "$FW_TAG_HOP" \
        -j REDIRECT --to-ports "$PORT" >/dev/null 2>&1 || \
      ip6tables -t nat -A PREROUTING -p udp --dport "${HOP_LO}:${HOP_HI}" -m comment --comment "$FW_TAG_HOP" \
        -j REDIRECT --to-ports "$PORT" >/dev/null 2>&1 || true
    fi
    save_iptables || true
    log "port hopping: udp ${HOP} -> ${PORT} (iptables nat)"
  elif command -v nft >/dev/null 2>&1; then
    nft add table inet hysteria-hop 2>/dev/null || true
    nft add chain inet hysteria-hop prerouting '{ type nat hook prerouting priority dstnat ; policy accept ; }' 2>/dev/null || true
    if ! nft list chain inet hysteria-hop prerouting 2>/dev/null | grep -q "dport ${HOP_LO}-${HOP_HI}"; then
      nft add rule inet hysteria-hop prerouting udp dport "${HOP_LO}-${HOP_HI}" redirect to ":${PORT}" \
        || warn "nft: failed to add port hopping rule"
    fi
    persist_nft
    log "port hopping: udp ${HOP} -> ${PORT} (nft table inet hysteria-hop)"
  else
    warn "port hopping: no iptables/nft backend; skipped"
  fi
}

hop_present() {
  [ -n "$HOP" ] || return 0
  local a b
  a="$(iptables -t nat -S PREROUTING 2>/dev/null || true)"
  b="$(nft list table inet hysteria-hop 2>/dev/null || true)"
  grep -q -- "--comment \"\?${FW_TAG_HOP}" <<<"$a" || grep -q "dport ${HOP_LO}-${HOP_HI}" <<<"$b"
}

remove_firewall() {
  local t line rules ipt
  if command -v ufw >/dev/null 2>&1; then
    ufw delete allow "${PORT}/udp" >/dev/null 2>&1 || true
    # 80/tcp is shared with TrustTunnel's certbot renewals: keep it if TT uses Let's Encrypt
    if [ "$ST_CERT_MODE" = "letsencrypt" ] && ! grep -qx 'CERT_MODE=letsencrypt' "$TT_STATE" 2>/dev/null; then
      ufw delete allow 80/tcp >/dev/null 2>&1 || true
    fi
  fi
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    for t in filter nat mangle; do
      rules="$("$ipt" -t "$t" -S 2>/dev/null || true)"
      while IFS= read -r line; do
        [ -n "$line" ] || continue
        local -a args
        read -ra args <<<"${line/-A /-D }"
        "$ipt" -t "$t" "${args[@]}" >/dev/null 2>&1 || true
      done < <(grep -E -- "^-A .*--comment \"?(${FW_TAG}|${FW_TAG_ACME}|${FW_TAG_HOP})\"?( |$)" <<<"$rules" || true)
    done
  done
  save_iptables || true
  if command -v nft >/dev/null 2>&1; then
    local fam tbl chain h
    while read -r fam tbl chain h; do
      [ -n "$h" ] && nft delete rule "$fam" "$tbl" "$chain" handle "$h" 2>/dev/null || true
    done < <(nft -a list ruleset 2>/dev/null | awk -v t1="\"$FW_TAG\"" -v t2="\"$FW_TAG_ACME\"" '
      /^table / { fam=$2; tbl=$3 }
      /^[[:space:]]*chain / { chain=$2 }
      /comment/ && (index($0, "comment " t1) || index($0, "comment " t2)) {
        for (i=1;i<=NF;i++) if ($i=="handle") print fam, tbl, chain, $(i+1)
      }')
    nft delete table inet hysteria-hop 2>/dev/null || true
    nft delete table inet hysteria-harden 2>/dev/null || true
    persist_nft
  fi
}

# ---------- network hardening ----------
apply_sysctl() {
  local k v kv changed=0 tmp
  tmp="$(mktmp)/sysctl.conf"; : > "$tmp"
  for kv in "$@"; do
    k="${kv%%=*}"; v="${kv#*=}"
    [ "$(sysctl -n "$k" 2>/dev/null)" != "$v" ] && changed=1
    printf '%s=%s\n' "$k" "$v" >> "$tmp"
  done
  if [ -f "$SYSCTL_FILE" ] && cmp -s "$tmp" "$SYSCTL_FILE"; then
    log "sysctl: hardening already in place ($SYSCTL_FILE)"
  else
    cp "$tmp" "$SYSCTL_FILE"; log "sysctl: wrote $SYSCTL_FILE"
  fi
  sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1 || \
    while read -r line; do [ -n "$line" ] && sysctl -w "$line" >/dev/null 2>&1 || true; done < "$SYSCTL_FILE"
  [ "$changed" = "1" ] && log "sysctl: applied (udp buffers, mtu_probing, bbr)"
  return 0
}

mss_clamp_present() {
  local m n
  m="$(iptables -t mangle -S 2>/dev/null || true)"
  n="$(nft list ruleset 2>/dev/null || true)"
  grep -q "clamp-mss-to-pmtu" <<<"$m" || grep -qE "clamp-mss-to-pmtu|maxseg size set" <<<"$n"
}

harden_network() {
  [ "$HARDEN" = "1" ] || { log "hardening skipped (--no-harden)"; return 0; }
  log "hardening network (same values as the Xray/TrustTunnel scripts)"
  # 16 MB UDP buffers are what quic-go (Hysteria) recommends
  apply_sysctl \
    "net.core.rmem_max=16777216" \
    "net.core.wmem_max=16777216" \
    "net.ipv4.tcp_mtu_probing=1" \
    "net.ipv4.tcp_base_mss=1024" \
    "net.ipv4.tcp_slow_start_after_idle=0" \
    "net.core.default_qdisc=fq" \
    "net.ipv4.tcp_congestion_control=bbr"
  # MSS clamp only matters for TCP; added only if no other script added one
  if mss_clamp_present; then
    log "mss: clamp already present (shared), nothing to add"
  elif command -v iptables >/dev/null 2>&1 && \
       iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN \
         -m comment --comment "$FW_TAG" -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1; then
    save_iptables || true; log "mss: clamp-to-pmtu enabled (iptables, tagged $FW_TAG)"
  elif command -v nft >/dev/null 2>&1; then
    nft add table inet hysteria-harden 2>/dev/null || true
    nft add chain inet hysteria-harden post '{ type filter hook postrouting priority mangle ; policy accept ; }' 2>/dev/null || true
    nft add rule inet hysteria-harden post tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null \
      && { persist_nft; log "mss: clamp-to-pmtu enabled (nft)"; } || warn "mss: failed to add nft clamp"
  fi
  return 0
}

unharden_network() {
  if [ -f "$SYSCTL_FILE" ]; then
    rm -f "$SYSCTL_FILE"
    log "sysctl: removed $SYSCTL_FILE (runtime values kept; other scripts' files still apply)"
  fi
  return 0   # tagged MSS clamp / nft tables are removed by remove_firewall
}

# ---------- links ----------
urlenc() { python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1"; }

link_for() {   # link_for USER PASS PORTSPEC LABEL
  local q
  q="sni=$(urlenc "$HY_HOST")"
  if [ "$PINNED" = "1" ]; then q="$q&insecure=1&pinSHA256=${PIN}"; fi
  [ -n "$OBFS_PW" ] && q="$q&obfs=salamander&obfs-password=$(urlenc "$OBFS_PW")"
  printf 'hysteria2://%s:%s@%s:%s/?%s#%s\n' "$(urlenc "$1")" "$(urlenc "$2")" "$PUB_IP" "$3" "$q" "$(urlenc "$4")"
}

write_links() {
  local out="$WORKDIR/links.txt" i
  : > "$out"
  for i in "${!USERS[@]}"; do
    link_for "${USERS[$i]}" "${PASSES[$i]}" "$PORT" "${USERS[$i]}@${PUB_IP}" >> "$out"
  done
  if [ -n "$HOP" ]; then
    printf '# with port hopping (clients that support multi-port, e.g. official/Hiddify/NekoBox):\n' >> "$out"
    for i in "${!USERS[@]}"; do
      link_for "${USERS[$i]}" "${PASSES[$i]}" "${PORT},${HOP}" "${USERS[$i]}-hop@${PUB_IP}" >> "$out"
    done
  fi
  log "links saved to $out"
}

# ---------- client config (official hysteria binary in client mode) ----------
write_client_config() {   # write_client_config OUT SERVER USER PASS SOCKS_LISTEN [HTTP_LISTEN]
  python3 - "$@" "$HY_HOST" "$PINNED" "${PIN:-}" "${OBFS_PW:-}" <<'PY'
import json, sys
a = sys.argv[1:]
out, server, user, pw, socks = a[0:5]
http = a[5] if len(a) == 10 else ""
host, pinned, pin, obfs = a[-4:]
q = json.dumps
L = [f"server: {q(server)}", f"auth: {q(user + ':' + pw)}", "",
     "tls:", f"  sni: {q(host)}"]
if pinned == "1":
    L += ["  insecure: true", f"  pinSHA256: {q(pin)}"]
if obfs:
    L += ["", "obfs:", "  type: salamander", "  salamander:", f"    password: {q(obfs)}"]
L += ["", "quic:", "  initStreamReceiveWindow: 8388608", "  maxStreamReceiveWindow: 8388608",
      "  initConnReceiveWindow: 20971520", "  maxConnReceiveWindow: 20971520",
      "  keepAlivePeriod: 10s", "",
      "transport:", "  udp:", "    hopInterval: 30s", "",
      "socks5:", f"  listen: {q(socks)}"]
if http:
    L += ["", "http:", f"  listen: {q(http)}"]
open(out, "w").write("\n".join(L) + "\n")
PY
}

# ---------- subscriptions ----------
# >>> vpn-sub: shared subscription server >>>
# This block is identical in deploy-xray.sh and deploy-hysteria2.sh: both scripts
# publish their client profiles into one service (vpn-sub, tcp/2096 by default).
# Subscription N (/sub/<token>) holds user N of every protocol installed on the
# server. The token is an HMAC of the slot number with a random server secret, so
# subscription URLs survive re-runs and even --force key rotation: clients just
# refresh and receive the new keys.
# Needs: log/warn/die/mktmp, PUB_IP, WORKDIR, SUB, SUB_PORT, SUB_PORT_SET,
#        SUB_DOMAIN, SUB_CERT, SUB_KEY from the including script.
VSUB_STATE="/var/lib/vpn-sub"
VSUB_LIB="/usr/local/lib/vpn-sub"
VSUB_PY="$VSUB_LIB/server.py"
VSUB_UNIT="/etc/systemd/system/vpn-sub.service"
VSUB_USER="vpnsub"
VSUB_FW_TAG="vpn-sub"
VSUB_LE_HOOK="/etc/letsencrypt/renewal-hooks/deploy/vpn-sub.sh"
VSUB_DEFAULT_PORT="2096"

vsub_write_py() {   # vsub_write_py FILE
  mkdir -p "$(dirname "$1")"
  cat > "$1" <<'VSUBPY'
#!/usr/bin/env python3
# vpn-sub: subscription server for deploy-xray.sh and deploy-hysteria2.sh.
# Serves /sub/<token> as a base64 link list (v2rayN/v2rayNG/Hiddify/Streisand/
# Shadowrocket/NekoBox/Happ/Karing...), a Clash Meta (mihomo) profile or a
# sing-box profile, picked by ?format= or by the client's User-Agent.
# Python 3 standard library only.
import argparse, base64, hashlib, hmac, json, os, re, socket, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
PROTO_ORDER = ("xray", "hysteria2")
FORMATS = ("base64", "plain", "clash", "singbox")
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
           "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")
TEST_URL = "https://www.gstatic.com/generate_204"


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def secret(state):
    with open(os.path.join(state, "secret"), "rb") as f:
        return f.read().strip()


def token(key, slot):
    d = hmac.new(key, f"slot:{slot}".encode(), hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def protos(state):
    try:
        names = os.listdir(os.path.join(state, "nodes"))
    except OSError:
        return []
    return sorted(names, key=lambda p: (PROTO_ORDER.index(p) if p in PROTO_ORDER else 99, p))


def slots(state):
    found = set()
    for p in protos(state):
        for fn in os.listdir(os.path.join(state, "nodes", p)):
            m = re.match(r"^([0-9]{1,4})\.json$", fn)
            if m:
                found.add(int(m.group(1)))
    return sorted(found)


def find_slot(state, tok):
    key = secret(state)
    hit = None
    for s in slots(state):
        if hmac.compare_digest(token(key, s), tok):
            hit = s
    return hit


def nodes(state, slot):
    out = []
    for p in protos(state):
        n = read_json(os.path.join(state, "nodes", p, f"{slot}.json"))
        if isinstance(n, dict):
            out.append(n)
    return out


def unique(items, key):
    seen = {}
    for it in items:
        base = it[key]
        n = seen.get(base, 0)
        seen[base] = n + 1
        if n:
            it[key] = f"{base} ({n + 1})"
    return items


# ---- renderers ----
def r_plain(ns):
    return "".join(u + "\n" for n in ns for u in n.get("uris", []))


def r_base64(ns):
    return base64.b64encode(r_plain(ns).encode()).decode()


def y_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def y_lines(obj, ind=0):
    pad, out = "  " * ind, []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{k}:")
                out += y_lines(v, ind + 1)
            elif isinstance(v, dict):
                out.append(f"{pad}{k}: {{}}")
            elif isinstance(v, list):
                out.append(f"{pad}{k}: []")
            else:
                out.append(f"{pad}{k}: {y_scalar(v)}")
    else:
        for v in obj:
            if isinstance(v, dict) and v:
                sub = y_lines(v, ind + 1)
                out.append(f"{pad}- {sub[0].lstrip()}")
                out += sub[1:]
            elif isinstance(v, (dict, list)):
                out.append(f"{pad}- {json.dumps(v)}")
            else:
                out.append(f"{pad}- {y_scalar(v)}")
    return out


def r_clash(ns):
    proxies = unique([dict(p) for n in ns for p in n.get("clash", [])], "name")
    names = [p["name"] for p in proxies]
    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning",
        "ipv6": True, "unified-delay": True, "tcp-concurrent": True,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "default-nameserver": ["1.1.1.1", "8.8.8.8"],
                "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]},
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["AUTO"] + names},
            {"name": "AUTO", "type": "url-test", "url": TEST_URL, "interval": 300,
             "tolerance": 50, "proxies": names}],
        "rules": [f"IP-CIDR{'6' if ':' in c else ''},{c},DIRECT,no-resolve" for c in PRIVATE]
                 + ["MATCH,PROXY"],
    }
    return "# generated by vpn-sub\n" + "\n".join(y_lines(cfg)) + "\n"


def r_singbox(ns):
    obs = unique([dict(o) for n in ns for o in n.get("singbox", [])], "tag")
    tags = [o["tag"] for o in obs]
    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {"servers": [{"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
                             "detour": "proxy"},
                            {"type": "local", "tag": "dns-local"}],
                "final": "dns-remote"},
        "inbounds": [{"type": "tun", "tag": "tun-in",
                      "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                      "mtu": 9000, "auto_route": True, "strict_route": True, "stack": "mixed"},
                     {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
                      "listen_port": 2080}],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["auto"] + tags,
                       "default": "auto"},
                      {"type": "urltest", "tag": "auto", "outbounds": tags, "url": TEST_URL,
                       "interval": "5m"}] + obs + [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [{"action": "sniff"},
                            {"protocol": "dns", "action": "hijack-dns"},
                            {"ip_is_private": True, "outbound": "direct"}],
                  "final": "proxy", "auto_detect_interface": True,
                  "default_domain_resolver": "dns-local"},
    }
    return json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"


RENDER = {"base64": (r_base64, "text/plain; charset=utf-8"),
          "plain": (r_plain, "text/plain; charset=utf-8"),
          "clash": (r_clash, "text/yaml; charset=utf-8"),
          "singbox": (r_singbox, "application/json; charset=utf-8")}


def detect(ua):
    u = ua.lower()
    if any(s in u for s in ("clash", "mihomo", "stash", "flclash", "koala")):
        return "clash"
    if "sing-box" in u or re.match(r"^sf[aimt]/", u):
        return "singbox"
    return "base64"


def title_of(ns, slot):
    server = next((n.get("server") for n in ns if n.get("server")), "")
    return f"VPN {server} #{slot}".strip()


# ---- HTTP ----
class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15

    def version_string(self):
        return "nginx"

    def log_message(self, *args):  # never log tokens
        pass

    def reply(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=(), send_body=True):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def handle_one(self, send_body):
        state = self.server.state
        u = urlsplit(self.path)
        parts = u.path.strip("/").split("/")
        if len(parts) != 2 or parts[0] != "sub" or not TOKEN_RE.match(parts[1]):
            return self.reply(404, b"Not Found\n", send_body=send_body)
        slot = find_slot(state, parts[1])
        ns = nodes(state, slot) if slot is not None else []
        if not ns:
            return self.reply(404, b"Not Found\n", send_body=send_body)
        fmt = (parse_qs(u.query).get("format") or [""])[0].lower()
        if fmt not in FORMATS:
            fmt = detect(self.headers.get("User-Agent", ""))
        fn, ctype = RENDER[fmt]
        body = fn(ns).encode()
        title = title_of(ns, slot)
        ext = {"clash": "yaml", "singbox": "json"}.get(fmt, "txt")
        headers = [("profile-update-interval", "12"),
                   ("profile-title", "base64:" + base64.b64encode(title.encode()).decode()),
                   ("Content-Disposition",
                    f"attachment; filename*=UTF-8''{quote(title.replace(' ', '_'))}.{ext}")]
        self.reply(200, body, ctype, headers, send_body)

    def do_GET(self):
        self.handle_one(True)

    def do_HEAD(self):
        self.handle_one(False)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass  # scanners and failed TLS handshakes are not worth a traceback


def serve(state):
    conf = read_json(os.path.join(state, "server.conf"), {}) or {}
    port = int(conf.get("port", 2096))
    try:
        Server.address_family = socket.AF_INET6
        srv = Server(("::", port), Handler, bind_and_activate=False)
        srv.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        srv.server_bind()
        srv.server_activate()
    except OSError:
        Server.address_family = socket.AF_INET
        srv = Server(("0.0.0.0", port), Handler)
    srv.state = state
    if conf.get("tls"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(os.path.join(state, "tls", "cert.pem"),
                            os.path.join(state, "tls", "key.pem"))
        # the handshake runs in the request thread, so a slow client cannot stall accept()
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"vpn-sub listening on tcp/{port} ({'https' if conf.get('tls') else 'http'})", flush=True)
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("serve", "token", "render"))
    ap.add_argument("--state", default="/var/lib/vpn-sub")
    ap.add_argument("--slot", type=int, default=1)
    ap.add_argument("--format", default="base64", choices=FORMATS)
    a = ap.parse_args()
    if a.cmd == "serve":
        serve(a.state)
    elif a.cmd == "token":
        print(token(secret(a.state), a.slot))
    else:
        sys.stdout.write(RENDER[a.format][0](nodes(a.state, a.slot)))


if __name__ == "__main__":
    main()
VSUBPY
  chmod 0755 "$1"
}

vsub_conf() {   # vsub_conf KEY -> value from server.conf (empty if unset)
  python3 - "$VSUB_STATE/server.conf" "$1" <<'PY' 2>/dev/null || true
import json, sys
try:
    v = json.load(open(sys.argv[1])).get(sys.argv[2], "")
    print("1" if v is True else ("" if v is False else v))
except Exception:
    pass
PY
}

vsub_has_nodes() {   # vsub_has_nodes [PROTO]
  local d="$VSUB_STATE/nodes${1:+/$1}"
  [ -d "$d" ] && [ -n "$(find "$d" -name '*.json' 2>/dev/null | head -n1)" ]
}

vsub_port_owner() {   # tcp listeners on PORT (process names), empty if free
  ss -H -ltnp 2>/dev/null | awk -v p=":$1" '$4 ~ p"$"' \
    | grep -o 'users:(("[^"]*"' | sed 's/users:(("//' | sort -u | tr '\n' ' ' || true
}

# resolve VSUB_PORT / VSUB_TLS / VSUB_HOST from options + the stored config;
# validates everything before the main script changes the system
vsub_plan() {
  [ "$SUB" = "1" ] || return 0
  local old_port; old_port="$(vsub_conf port)"
  if [ "$SUB_PORT_SET" = "1" ]; then VSUB_PORT="$SUB_PORT"
  else VSUB_PORT="${old_port:-$VSUB_DEFAULT_PORT}"; fi
  case "$VSUB_PORT" in ''|*[!0-9]*) die "--sub-port must be a number" ;; esac
  [ "$VSUB_PORT" -ge 1 ] && [ "$VSUB_PORT" -le 65535 ] || die "--sub-port out of range"
  [ "$VSUB_PORT" = "${PORT:-}" ] && [ "${VSUB_SELF_PROTO:-tcp}" = "tcp" ] \
    && die "--sub-port $VSUB_PORT equals the VPN port; pick another one"
  local own; own="$(vsub_port_owner "$VSUB_PORT")"
  if [ -n "$own" ] && ! { [ "$VSUB_PORT" = "$old_port" ] && systemctl is-active --quiet vpn-sub 2>/dev/null; }; then
    die "subscription port tcp/$VSUB_PORT is busy ($own); use --sub-port N or --no-sub"
  fi
  VSUB_TLS="0"; VSUB_HOST=""; VSUB_CERT_SRC=""
  if [ -n "$SUB_CERT$SUB_KEY" ]; then
    [ -n "$SUB_CERT" ] && [ -n "$SUB_KEY" ] || die "--sub-cert and --sub-key must be given together"
    [ -n "$SUB_DOMAIN" ] || die "--sub-cert/--sub-key need --sub-domain (the name in the certificate)"
    [ -r "$SUB_CERT" ] && [ -r "$SUB_KEY" ] || die "cannot read --sub-cert/--sub-key"
    VSUB_TLS="1"; VSUB_HOST="$SUB_DOMAIN"; VSUB_CERT_SRC="provided"
  elif [ -n "$SUB_DOMAIN" ]; then
    [ -f "/etc/letsencrypt/live/$SUB_DOMAIN/fullchain.pem" ] \
      || die "no Let's Encrypt certificate for $SUB_DOMAIN in /etc/letsencrypt/live (get one first, e.g. deploy-hysteria2.sh --domain $SUB_DOMAIN, or pass --sub-cert/--sub-key)"
    VSUB_TLS="1"; VSUB_HOST="$SUB_DOMAIN"; VSUB_CERT_SRC="letsencrypt"
  elif [ "$(vsub_conf tls)" = "1" ] && [ -f "$VSUB_STATE/tls/cert.pem" ]; then
    VSUB_TLS="1"; VSUB_HOST="$(vsub_conf host)"; VSUB_CERT_SRC="$(vsub_conf cert_src)"
  fi
  if [ "$VSUB_TLS" = "0" ]; then
    case "$PUB_IP" in *:*) VSUB_HOST="[$PUB_IP]" ;; *) VSUB_HOST="$PUB_IP" ;; esac
  fi
  return 0
}

vsub_url() {   # vsub_url SLOT [FORMAT]
  local scheme="http" tok
  [ "$VSUB_TLS" = "1" ] && scheme="https"
  tok="$(python3 "$VSUB_PY" token --state "$VSUB_STATE" --slot "$1")"
  printf '%s://%s:%s/sub/%s%s\n' "$scheme" "$VSUB_HOST" "$VSUB_PORT" "$tok" "${2:+?format=$2}"
}

vsub_fw_allow() {   # tagged rule for tcp/PORT, same backends as the scripts
  local port="$1" done_any=0 tgt fam="" tbl="" chain="" rules
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
    ufw allow "${port}/tcp" comment "$VSUB_FW_TAG" >/dev/null 2>&1 || ufw allow "${port}/tcp" >/dev/null 2>&1 || true
    done_any=1
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p tcp --dport "$port" -m comment --comment "$VSUB_FW_TAG" -j ACCEPT >/dev/null 2>&1 || \
      iptables -I INPUT -p tcp --dport "$port" -m comment --comment "$VSUB_FW_TAG" -j ACCEPT
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
    done_any=1
  fi
  if [ "$done_any" = "0" ] && command -v nft >/dev/null 2>&1; then
    tgt="$(nft list chains 2>/dev/null | awk '/^table /{f=$2;t=$3} /^[[:space:]]*chain /{c=$2} /hook input/{if(!d){print f,t,c;d=1}}')"
    [ -n "$tgt" ] && read -r fam tbl chain <<<"$tgt" || true
    if [ -z "$fam" ]; then
      nft add table inet filter 2>/dev/null || true
      nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }' 2>/dev/null || true
      fam=inet; tbl=filter; chain=input
    fi
    rules="$(nft list chain "$fam" "$tbl" "$chain" 2>/dev/null || true)"
    grep -Eq "tcp dport ${port} .*comment \"${VSUB_FW_TAG}\"" <<<"$rules" || \
      nft add rule "$fam" "$tbl" "$chain" tcp dport "$port" accept comment "\"$VSUB_FW_TAG\"" 2>/dev/null || true
    nft list ruleset > /etc/nftables.conf 2>/dev/null && systemctl enable nftables >/dev/null 2>&1 || true
  fi
  log "firewall: allowed tcp/${port} for subscriptions"
}

vsub_fw_remove() {   # vsub_fw_remove PORT -> drop every rule tagged vpn-sub
  local port="$1" line rules fam tbl chain h
  if [ -n "$port" ] && command -v ufw >/dev/null 2>&1; then
    ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    rules="$(iptables -S INPUT 2>/dev/null || true)"
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      local -a args
      read -ra args <<<"${line/-A INPUT/-D INPUT}"
      iptables "${args[@]}" >/dev/null 2>&1 || true
    done < <(grep -E -- "--comment \"?${VSUB_FW_TAG}\"?( |$)" <<<"$rules" || true)
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
  fi
  if command -v nft >/dev/null 2>&1; then
    while read -r fam tbl chain h; do
      [ -n "$h" ] && nft delete rule "$fam" "$tbl" "$chain" handle "$h" 2>/dev/null || true
    done < <(nft -a list ruleset 2>/dev/null | awk -v t="\"$VSUB_FW_TAG\"" '
      /^table / { fam=$2; tbl=$3 }
      /^[[:space:]]*chain / { chain=$2 }
      index($0, "comment " t) { for (i=1;i<=NF;i++) if ($i=="handle") print fam, tbl, chain, $(i+1) }')
    [ -s /etc/nftables.conf ] && nft list ruleset > /etc/nftables.conf 2>/dev/null || true
  fi
}

vsub_write_le_hook() {
  mkdir -p "$(dirname "$VSUB_LE_HOOK")"
  cat > "$VSUB_LE_HOOK" <<EOF
#!/bin/sh
# installed by deploy-xray.sh / deploy-hysteria2.sh — renewed cert for vpn-sub
[ "\${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/${VSUB_HOST}" ] || exit 0
install -m 0640 -o root -g ${VSUB_USER} "\$RENEWED_LINEAGE/fullchain.pem" ${VSUB_STATE}/tls/cert.pem
install -m 0640 -o root -g ${VSUB_USER} "\$RENEWED_LINEAGE/privkey.pem"   ${VSUB_STATE}/tls/key.pem
systemctl restart vpn-sub >/dev/null 2>&1 || true
EOF
  chmod 0755 "$VSUB_LE_HOOK"
}

# vsub_publish PROTO JSONL [STATE] -> one node per line, line N = slot N; stale slots removed
vsub_publish() {
  local src="$2" dir="${3:-$VSUB_STATE}/nodes/$1"
  mkdir -p "$dir"
  python3 - "$src" "$dir" <<'PY'
import json, os, sys
src, d = sys.argv[1:3]
keep = set()
for i, line in enumerate(open(src), 1):
    line = line.strip()
    if not line:
        continue
    json.loads(line)
    with open(os.path.join(d, f"{i}.json"), "w") as f:
        f.write(line + "\n")
    keep.add(f"{i}.json")
for fn in os.listdir(d):
    if fn.endswith(".json") and fn not in keep:
        os.remove(os.path.join(d, fn))
PY
}

vsub_install() {   # install/refresh the service; call after vsub_publish
  [ "$SUB" = "1" ] || return 0
  local old_port; old_port="$(vsub_conf port)"
  id "$VSUB_USER" >/dev/null 2>&1 || \
    useradd --system --no-create-home --home-dir "$VSUB_STATE" --shell /usr/sbin/nologin "$VSUB_USER" 2>/dev/null || \
    useradd -r -M -d "$VSUB_STATE" -s /usr/sbin/nologin "$VSUB_USER"
  mkdir -p "$VSUB_STATE/nodes"
  [ -s "$VSUB_STATE/secret" ] || { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$VSUB_STATE/secret"; echo >> "$VSUB_STATE/secret"; }
  vsub_write_py "$VSUB_PY"
  if [ "$VSUB_TLS" = "1" ]; then
    mkdir -p "$VSUB_STATE/tls"
    case "$VSUB_CERT_SRC" in
      provided)
        if [ -n "$SUB_CERT" ]; then
          install -m 0640 "$SUB_CERT" "$VSUB_STATE/tls/cert.pem"
          install -m 0640 "$SUB_KEY"  "$VSUB_STATE/tls/key.pem"
        fi ;;
      letsencrypt)
        install -m 0640 "/etc/letsencrypt/live/$VSUB_HOST/fullchain.pem" "$VSUB_STATE/tls/cert.pem"
        install -m 0640 "/etc/letsencrypt/live/$VSUB_HOST/privkey.pem"   "$VSUB_STATE/tls/key.pem"
        vsub_write_le_hook ;;
    esac
  else
    rm -rf "$VSUB_STATE/tls"; rm -f "$VSUB_LE_HOOK"
  fi
  python3 - "$VSUB_STATE/server.conf" "$VSUB_PORT" "$VSUB_TLS" "$VSUB_HOST" "$VSUB_CERT_SRC" <<'PY'
import json, sys
f, port, tls, host, src = sys.argv[1:6]
json.dump({"port": int(port), "tls": tls == "1", "host": host, "cert_src": src}, open(f, "w"), indent=2)
PY
  chown -R root:"$VSUB_USER" "$VSUB_STATE"
  chmod 0750 "$VSUB_STATE" "$VSUB_STATE/nodes" "$VSUB_STATE"/nodes/* 2>/dev/null || true
  find "$VSUB_STATE" -type f -exec chmod 0640 {} + 2>/dev/null || true
  [ -d "$VSUB_STATE/tls" ] && chmod 0750 "$VSUB_STATE/tls"
  local caps=""
  [ "$VSUB_PORT" -lt 1024 ] && caps="AmbientCapabilities=CAP_NET_BIND_SERVICE"
  cat > "$VSUB_UNIT" <<EOF
[Unit]
Description=VPN subscription server (deploy-xray.sh / deploy-hysteria2.sh)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${VSUB_USER}
Group=${VSUB_USER}
ExecStart=/usr/bin/env python3 ${VSUB_PY} serve --state ${VSUB_STATE}
${caps}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadOnlyPaths=${VSUB_STATE}
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable vpn-sub >/dev/null 2>&1 || true
  systemctl restart vpn-sub
  sleep 1
  systemctl is-active --quiet vpn-sub || { warn "vpn-sub did not start: journalctl -u vpn-sub -n 30"; return 1; }
  if [ -n "$old_port" ] && [ "$old_port" != "$VSUB_PORT" ]; then vsub_fw_remove "$old_port"; fi
  vsub_fw_allow "$VSUB_PORT"
  log "subscription server active on tcp/${VSUB_PORT} ($([ "$VSUB_TLS" = "1" ] && echo "https, $VSUB_HOST" || echo http))"
}

vsub_remove() {   # stop and delete the whole service (when no protocol uses it)
  local port; port="$(vsub_conf port)"
  systemctl stop vpn-sub >/dev/null 2>&1 || true
  systemctl disable vpn-sub >/dev/null 2>&1 || true
  rm -f "$VSUB_UNIT" "$VSUB_LE_HOOK"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed vpn-sub >/dev/null 2>&1 || true
  vsub_fw_remove "$port"
  rm -rf "$VSUB_STATE" "$VSUB_LIB"
  id "$VSUB_USER" >/dev/null 2>&1 && userdel "$VSUB_USER" >/dev/null 2>&1 || true
  log "subscription server removed (no protocol publishes to it anymore)"
}

vsub_unpublish() {   # vsub_unpublish PROTO
  [ -d "$VSUB_STATE/nodes/$1" ] || return 0
  rm -rf "$VSUB_STATE/nodes/$1"
  log "subscriptions: removed $1 profiles"
  if vsub_has_nodes; then
    systemctl restart vpn-sub >/dev/null 2>&1 || true
  else
    vsub_remove
  fi
}

vsub_fetch() {   # vsub_fetch SLOT FORMAT -> body on stdout, via 127.0.0.1
  local url
  url="$(vsub_url "$1" "$2")"
  if [ "$VSUB_TLS" = "1" ]; then
    curl -fsS --noproxy "*" --max-time 10 --resolve "${VSUB_HOST}:${VSUB_PORT}:127.0.0.1" "$url"
  else
    curl -fsS --noproxy "*" --max-time 10 "http://127.0.0.1:${VSUB_PORT}/${url#*://*/}"
  fi
}

# vsub_selftest PROTO FIRST_URI -> every format of slot 1 is served and carries this protocol
vsub_selftest() {
  local b64 clash sb
  b64="$(vsub_fetch 1 base64 2>/dev/null)" || { warn "subscription self-test: no answer on tcp/${VSUB_PORT}"; return 1; }
  printf '%s' "$b64" | base64 -d 2>/dev/null | grep -qF "$2" \
    || { warn "subscription self-test: base64 list lacks the $1 link"; return 1; }
  clash="$(vsub_fetch 1 clash 2>/dev/null)" && grep -q '^proxies:' <<<"$clash" \
    || { warn "subscription self-test: bad Clash profile"; return 1; }
  sb="$(vsub_fetch 1 singbox 2>/dev/null)" && python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["outbounds"])>3' <<<"$sb" \
    || { warn "subscription self-test: bad sing-box profile"; return 1; }
  log "subscription self-test OK (base64, clash, sing-box)"
}

vsub_preview() {   # vsub_preview PROTO JSONL OUTDIR -> user 1's profiles rendered locally (dry-run)
  local st f; st="$(mktmp)"
  vsub_write_py "$st/server.py"
  vsub_publish "$1" "$2" "$st"
  mkdir -p "$3"
  for f in base64 clash singbox; do
    python3 "$st/server.py" render --state "$st" --slot 1 --format "$f" > "$3/sub-1.$f"
  done
  log "dry-run: subscription profiles of user 1 written to $3/sub-1.{base64,clash,singbox}"
}

vsub_write_list() {   # vsub_write_list N LABEL... -> $WORKDIR/subscriptions.txt
  local n="$1" i out="$WORKDIR/subscriptions.txt"; shift
  {
    echo "# Subscriptions served by vpn-sub (tcp/${VSUB_PORT}). Subscription N = user N of every"
    echo "# protocol on this server (Xray VLESS-Reality and/or Hysteria2)."
    echo "#   auto     : base64 list (v2rayN, v2rayNG, Hiddify, Happ, Streisand, Shadowrocket, NekoBox,"
    echo "#              Karing, V2Box, FoXray); Clash and sing-box apps are detected by User-Agent"
    echo "#   clash    : Clash Verge Rev, FlClash, Clash Meta for Android, mihomo, Stash"
    echo "#   singbox  : sing-box apps (SFA, SFI, SFM), sing-box >= 1.12"
    for i in $(seq 1 "$n"); do
      echo
      echo "# $i: ${1:-user $i}"
      echo "auto:    $(vsub_url "$i")"
      echo "clash:   $(vsub_url "$i" clash)"
      echo "singbox: $(vsub_url "$i" singbox)"
      shift || true
    done
  } > "$out"
  chmod 0600 "$out"
  log "subscription URLs saved to $out"
}

vsub_check() {   # vsub_check PROTO -> prints [OK]/[!!] lines, returns the number of issues
  local proto="$1" issues=0 body
  vsub_has_nodes "$proto" || { log "  [--] subscriptions: not published for $proto"; return 0; }
  VSUB_PORT="$(vsub_conf port)"; VSUB_TLS="$(vsub_conf tls)"; VSUB_HOST="$(vsub_conf host)"
  if systemctl is-active --quiet vpn-sub 2>/dev/null; then log "  [OK] vpn-sub (subscriptions) active on tcp/${VSUB_PORT}"
  else warn "  [!!] vpn-sub (subscriptions) is NOT active"; issues=$((issues+1)); fi
  body="$(vsub_fetch 1 plain 2>/dev/null || true)"
  if [ -n "$body" ]; then log "  [OK] subscription #1 answers ($(grep -c '://' <<<"$body") link(s))"
  else warn "  [!!] subscription #1 does not answer"; issues=$((issues+1)); fi
  local fw ok=0
  fw="$(ufw status 2>/dev/null; iptables -S INPUT 2>/dev/null; nft list ruleset 2>/dev/null)"
  grep -qE "(^${VSUB_PORT}/tcp|--dport ${VSUB_PORT} .*ACCEPT|tcp dport ${VSUB_PORT} .*accept)" <<<"$fw" && ok=1
  if [ "$ok" = "1" ]; then log "  [OK] firewall allows tcp/${VSUB_PORT} (subscriptions)"
  else warn "  [!!] no firewall rule for tcp/${VSUB_PORT} (subscriptions)"; issues=$((issues+1)); fi
  return "$issues"
}

vsub_fix() {   # restart the service and re-open its port
  [ -f "$VSUB_UNIT" ] || return 0
  if ! systemctl is-active --quiet vpn-sub 2>/dev/null; then
    systemctl restart vpn-sub >/dev/null 2>&1 || true
    sleep 1
    systemctl is-active --quiet vpn-sub && log "  [fixed] vpn-sub restarted" || warn "  [!!] vpn-sub still down: journalctl -u vpn-sub -n 30"
  fi
  local p; p="$(vsub_conf port)"
  [ -n "$p" ] && vsub_fw_allow "$p"
}
# <<< vpn-sub: shared subscription server <<<

# one node per user (line N = user N), in every format vpn-sub serves
sub_nodes() {
  python3 - "$PUB_IP" "$PORT" "$HY_HOST" "$PINNED" "${PIN:-}" "${CERT_PATH:-}" "${OBFS_PW:-}" "$HOP" \
           "${#USERS[@]}" "${USERS[@]}" "${PASSES[@]}" <<'PY'
import json, sys
from urllib.parse import quote
ip, port, sni, pinned, pin, certf, obfs, hop, n = sys.argv[1:10]
n = int(n); users = sys.argv[10:10+n]; passes = sys.argv[10+n:10+2*n]
port = int(port)
host = f"[{ip}]" if ":" in ip else ip
pem = ""
if pinned == "1" and certf:
    try:
        pem = open(certf).read().strip()
    except OSError:
        pass
name = f"Hysteria2 {ip}"
for u, p in zip(users, passes):
    q = "sni=" + quote(sni, safe="")
    if pinned == "1":
        q += f"&insecure=1&pinSHA256={pin}"
    if obfs:
        q += "&obfs=salamander&obfs-password=" + quote(obfs, safe="")
    ui = quote(u, safe="") + ":" + quote(p, safe="")
    uris = [f"hysteria2://{ui}@{host}:{port}/?{q}#{quote(name)}"]
    if hop:
        uris.append(f"hysteria2://{ui}@{host}:{port},{hop}/?{q}#{quote(name + ' hop')}")
    clash = {"name": name, "type": "hysteria2", "server": ip, "port": port,
             "password": f"{u}:{p}", "sni": sni, "udp": True}
    if hop:
        clash["ports"] = f"{port},{hop}"
        clash["hop-interval"] = "30"
    if pinned == "1":
        clash["fingerprint"] = pin          # certificate pinning (sha256)
    if obfs:
        clash["obfs"] = "salamander"
        clash["obfs-password"] = obfs
    tls = {"enabled": True, "server_name": sni, "alpn": ["h3"]}
    if pem:
        tls["certificate"] = pem.splitlines()   # trust exactly this self-signed cert
    sbox = {"type": "hysteria2", "tag": name, "server": ip, "password": f"{u}:{p}", "tls": tls}
    if hop:
        sbox["server_ports"] = [hop.replace("-", ":")]
        sbox["hop_interval"] = "30s"
    else:
        sbox["server_port"] = port
    if obfs:
        sbox["obfs"] = {"type": "salamander", "password": obfs}
    print(json.dumps({"proto": "hysteria2", "server": ip, "uris": uris,
                      "clash": [clash], "singbox": [sbox]}))
PY
}

# publish (or withdraw, with --no-sub) this server's profiles in vpn-sub
publish_subs() {
  if [ "$SUB" != "1" ]; then
    vsub_unpublish hysteria2
    rm -f "$WORKDIR/subscriptions.txt"
    return 0
  fi
  local f; f="$(mktmp)/nodes.jsonl"
  sub_nodes > "$f"
  vsub_publish hysteria2 "$f"
  vsub_install || return 1
  vsub_selftest hysteria2 "hysteria2://$(urlenc "${USERS[0]}"):" || return 1
  vsub_write_list "${#USERS[@]}" "${USERS[@]}"
}

# ---------- E2E self-test ----------
self_test() {
  log "end-to-end self-test (hysteria client -> 127.0.0.1:${PORT}/udp)"
  local tdir got="" pid
  tdir="$(mktmp)"
  write_client_config "$tdir/c.yaml" "127.0.0.1:${PORT}" "${USERS[0]}" "${PASSES[0]}" "127.0.0.1:10893"
  setsid "$HY_BIN" client --disable-update-check -c "$tdir/c.yaml" </dev/null >"$tdir/c.log" 2>&1 &
  pid=$!
  sleep 3
  for _ in 1 2 3 4; do
    got="$(curl -s --max-time 20 --socks5-hostname 127.0.0.1:10893 https://api.ipify.org 2>/dev/null || true)"
    [ -n "$got" ] && break
    sleep 3
  done
  kill "$pid" 2>/dev/null || true; sleep 1; kill -9 "$pid" 2>/dev/null || true
  if [ "$got" = "$PUB_IP" ]; then
    log "self-test OK (egress IP = $got)"; return 0
  fi
  warn "self-test FAILED (got '${got:-empty}', expected $PUB_IP); client log:"
  tail -n 15 "$tdir/c.log" >&2 || true
  return 1
}

# ---------- diagnostics (--check) ----------
cfg_first_user() {   # prints "user<TAB>pass" of the first user and the obfs password
  python3 - "$CFG" <<'PY' 2>/dev/null || true
import json, re, sys
t = open(sys.argv[1]).read()
m = re.search(r'^obfs:.*?^\s+password:\s*(".*?")\s*$', t, re.S | re.M)
blk = re.search(r'^\s+userpass:\s*\n\s+(".*?")\s*:\s*(".*?")\s*$', t, re.M)
print((json.loads(blk.group(1)) + "\t" + json.loads(blk.group(2))) if blk else "")
print(json.loads(m.group(1)) if m else "")
PY
}

check_setup() {
  set +e
  log "diagnosing Hysteria2 setup (read-only)"
  local issues=0

  if systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then log "  [OK] $UNIT_NAME active"
  else warn "  [!!] $UNIT_NAME is NOT active"; issues=$((issues+1)); fi

  [ -f "$CFG" ] && log "  [OK] config present: $CFG" || { warn "  [!!] no config at $CFG"; issues=$((issues+1)); }

  local o; o="$(port_owners u "$PORT")"
  if grep -q hysteria <<<"$o"; then log "  [OK] listening on udp/${PORT}"
  elif [ -n "$o" ]; then warn "  [!!] udp/${PORT} is taken by: $o"; issues=$((issues+1))
  else warn "  [!!] nothing listens on udp/${PORT}"; issues=$((issues+1)); fi

  # neighbours
  local xp tp; xp="$(xray_ports | tr '\n' ' ')"; tp="$(tt_port)"
  if [ -n "$xp" ]; then
    if systemctl is-active --quiet xray 2>/dev/null; then log "  [OK] Xray active alongside (tcp ${xp% })"
    else warn "  [!!] Xray installed but NOT active -> bash deploy-xray.sh --fix"; issues=$((issues+1)); fi
  fi
  if [ -n "$tp" ]; then
    [ "$tp" = "$PORT" ] && { warn "  [!!] TrustTunnel uses the same port $PORT"; issues=$((issues+1)); }
    if systemctl is-active --quiet trusttunnel 2>/dev/null; then log "  [OK] TrustTunnel active alongside (tcp+udp $tp)"
    else warn "  [!!] TrustTunnel installed but NOT active -> bash deploy-trusttunnel.sh --fix"; issues=$((issues+1)); fi
  fi

  # certificate
  local crt="$CONF_DIR/certs/cert.pem"
  if [ -f "$crt" ]; then
    if openssl x509 -in "$crt" -noout -checkend 1209600 >/dev/null 2>&1; then
      log "  [OK] certificate valid until $(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)"
    else warn "  [!!] certificate expires within 14 days (or expired)"; issues=$((issues+1)); fi
  fi
  if [ "$ST_CERT_MODE" = "letsencrypt" ]; then
    [ -x "$LE_HOOK" ] && log "  [OK] LE renewal hook present" || { warn "  [!!] LE renewal hook missing"; issues=$((issues+1)); }
  fi

  # firewall + hopping
  local ufw_out ipt_out nft_out ok=0
  ufw_out="$(ufw status 2>/dev/null || true)"
  ipt_out="$(iptables -S INPUT 2>/dev/null || true)"
  nft_out="$(nft list ruleset 2>/dev/null || true)"
  grep -q "^${PORT}/udp" <<<"$ufw_out" && ok=1
  grep -qE -- "-p udp .*--dport ${PORT} .*-j ACCEPT" <<<"$ipt_out" && ok=1
  grep -qE "udp dport ${PORT} .*accept" <<<"$nft_out" && ok=1
  if [ "$ok" = "1" ]; then log "  [OK] firewall allows udp/${PORT}"
  else warn "  [!!] no firewall rule for udp/${PORT}"; issues=$((issues+1)); fi
  if [ -n "$HOP" ]; then
    if hop_present; then log "  [OK] port hopping udp ${HOP} -> ${PORT}"
    else warn "  [!!] port hopping rule for ${HOP} missing"; issues=$((issues+1)); fi
  fi

  # kernel knobs
  local rmax wmax
  rmax="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
  wmax="$(sysctl -n net.core.wmem_max 2>/dev/null || echo 0)"
  if [ "${rmax:-0}" -ge 16777216 ] && [ "${wmax:-0}" -ge 16777216 ]; then
    log "  [OK] UDP buffers rmem_max=$rmax wmem_max=$wmax"
  else warn "  [!!] UDP buffers too small (rmem_max=$rmax wmem_max=$wmax): QUIC throughput suffers"; issues=$((issues+1)); fi

  # live tunnel test through the running server
  if [ -x "$HY_BIN" ] && [ -f "$CFG" ] && systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    local fu u p
    fu="$(cfg_first_user)"
    u="$(printf '%s\n' "$fu" | sed -n '1p' | cut -f1)"
    p="$(printf '%s\n' "$fu" | sed -n '1p' | cut -f2)"
    OBFS_PW="$(printf '%s\n' "$fu" | sed -n '2p')"
    HY_HOST="${ST_HOST:-$HY_HOST}"
    PINNED="0"; PIN=""
    if [ -f "$crt" ] && is_self_signed "$crt"; then PINNED="1"; PIN="$(cert_pin "$crt")"; fi
    PUB_IP="${PUB_IP:-$(detect_ip || true)}"
    USERS=("$u"); PASSES=("$p")
    if [ -n "$u" ] && [ -n "$PUB_IP" ] && self_test >/dev/null 2>&1; then
      log "  [OK] live tunnel test passed (egress $PUB_IP)"
    else
      warn "  [!!] live tunnel test FAILED (run without --check to see the client log)"; issues=$((issues+1))
    fi
  fi

  if systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    local since errs
    since="$(systemctl show -p ActiveEnterTimestamp --value "$UNIT_NAME" 2>/dev/null)"
    errs="$(journalctl -u "$UNIT_NAME" --since "$since" --no-pager 2>/dev/null | grep -ciE '\bERROR\b|FATAL' || true)"
    [ "${errs:-0}" -gt 0 ] && log "  [--] ${errs} error line(s) since last start: journalctl -u $UNIT_NAME -n 50"
  fi

  vsub_check hysteria2
  issues=$((issues + $?))

  echo
  if [ "$issues" -eq 0 ]; then log "check: no problems found"; return 0; fi
  warn "check: $issues issue(s) found (see above)"
  return 1
}

# ---------- auto-repair (--fix) ----------
fix_setup() {
  set +e
  log "auto-repair (--fix): diagnosing first"
  check_setup && { log "nothing to fix"; return 0; }
  log "applying repairs"

  if [ -x "$HY_BIN" ] && [ -f "$UNIT_FILE" ] && ! systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    warn "  -> $UNIT_NAME not active; restarting"
    fix_perms
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart "$UNIT_NAME" >/dev/null 2>&1 || true
    sleep 3
    systemctl is-active --quiet "$UNIT_NAME" && log "  [fixed] $UNIT_NAME restarted" \
      || warn "  [!!] still down: journalctl -u $UNIT_NAME -n 50"
  fi

  if [ "$ST_CERT_MODE" = "letsencrypt" ] && [ -n "$ST_DOMAIN" ] && \
     ! openssl x509 -in "$CONF_DIR/certs/cert.pem" -noout -checkend 1209600 >/dev/null 2>&1; then
    warn "  -> renewing Let's Encrypt certificate for $ST_DOMAIN"
    DOMAIN="$ST_DOMAIN"; write_le_hook
    fw_allow tcp 80 "$FW_TAG_ACME"
    certbot renew --cert-name "$ST_DOMAIN" --force-renewal --non-interactive >/dev/null 2>&1 \
      && log "  [fixed] certificate renewed" || warn "  [!!] certbot renew failed"
  fi

  HARDEN="1"; harden_network
  open_firewall
  apply_hop
  vsub_has_nodes hysteria2 && vsub_fix

  echo
  log "re-checking after repairs"
  check_setup
  local rc2=$?
  [ "$rc2" -eq 0 ] && log "fix: all problems resolved" || warn "fix: some issues remain, see above"
  return "$rc2"
}

# ---------- uninstall ----------
uninstall() {
  [ -n "$ST_WORKDIR" ] && WORKDIR="$ST_WORKDIR"
  log "uninstalling Hysteria2 (udp $PORT${HOP:+, hop $HOP}) — Xray and TrustTunnel are left untouched"
  systemctl is-active --quiet xray 2>/dev/null && XRAY_WAS_ACTIVE="1"
  systemctl is-active --quiet trusttunnel 2>/dev/null && TT_WAS_ACTIVE="1"

  systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
  systemctl disable "$UNIT_NAME" >/dev/null 2>&1 || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1 || true

  remove_firewall
  unharden_network
  vsub_unpublish hysteria2
  if [ -f "$LE_HOOK" ]; then
    rm -f "$LE_HOOK"
    log "removed LE deploy hook; the certificate stays (certbot delete --cert-name ${ST_DOMAIN:-<domain>})"
  fi
  rm -f "$HY_BIN"
  rm -rf "$CONF_DIR" "$WORKDIR" /var/lib/hysteria
  id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" >/dev/null 2>&1 || true
  cleanup_tmp

  log "done. verifying leftovers:"
  local left="" p
  for p in "$HY_BIN" "$CONF_DIR" "$UNIT_FILE" "$WORKDIR" "$SYSCTL_FILE" "$LE_HOOK"; do
    [ -e "$p" ] && left="$left $p"
  done
  systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null && left="$left (service still active)"
  iptables-save 2>/dev/null | grep -q -- "--comment \"\?hysteria" && left="$left (iptables rules)"
  verify_neighbours || true
  if [ -n "$left" ]; then warn "leftovers remain:$left"; return 1; fi
  log "no leftovers found"
  return 0
}

# ---------- backup / rollback ----------
BACKUP=""
backup_existing() {
  [ -f "$CFG" ] || return 0
  BACKUP="$WORKDIR/backup-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$BACKUP"
  cp -a "$CFG" "$BACKUP"/
  [ -d "$CONF_DIR/certs" ] && cp -a "$CONF_DIR/certs" "$BACKUP"/ || true
  log "backed up existing config to $BACKUP"
}
rollback() {
  if [ -n "$BACKUP" ] && [ -d "$BACKUP" ]; then
    cp -a "$BACKUP/config.yaml" "$CFG"
    [ -d "$BACKUP/certs" ] && cp -a "$BACKUP/certs/." "$CONF_DIR/certs/" || true
    fix_perms
    systemctl restart "$UNIT_NAME" >/dev/null 2>&1 || true
    warn "restored previous config from $BACKUP and restarted $UNIT_NAME"
  else
    warn "no previous config to restore; leaving generated config in place"
  fi
}

# =====================================================================
#  main
# =====================================================================
if [ "$UNINSTALL" = "1" ]; then uninstall; exit $?; fi
if [ "$CHECK" = "1" ]; then check_setup; exit $?; fi
if [ "$FIX" = "1" ]; then fix_setup; exit $?; fi

[ "$DRY_RUN" = "1" ] || ensure_prereqs
if [ -z "$PUB_IP" ]; then PUB_IP="$(detect_ip)" || die "cannot detect public IP; pass --ip"; fi
mkdir -p "$WORKDIR"
umask 077

# hostname: --domain/--hostname > previous install > Xray's mask domain > www.bing.com
if [ -z "$HY_HOST" ]; then HY_HOST="$(xray_sni)"; [ -n "$HY_HOST" ] || HY_HOST="www.bing.com"; fi
if [ -z "$MASQ" ]; then
  if [ "$CERT_MODE" = "self-signed" ]; then MASQ="https://${HY_HOST}/"; else MASQ="https://www.bing.com/"; fi
fi

REUSE="0"
load_existing && [ "$FORCE" != "1" ] && REUSE="1"
log "public IP: $PUB_IP   udp port: $PORT${HOP:+ (hop $HOP)}   sni: $HY_HOST   cert: $CERT_MODE   users: $NCLIENTS"

if [ "$DRY_RUN" = "1" ]; then
  log "DRY RUN: no system changes"
  D="$WORKDIR/dry-run"; mkdir -p "$D/certs"
  build_users
  case "$CERT_MODE" in
    provided) cert_provided "$D/certs" ;;
    letsencrypt) CERT_PATH="$D/certs/cert.pem"; KEY_PATH="$D/certs/key.pem"
                 warn "dry-run: Let's Encrypt not requested, cert paths are placeholders" ;;
    *) cert_selfsigned "$D/certs" ;;
  esac
  PINNED="0"; PIN=""
  if [ -f "$CERT_PATH" ] && is_self_signed "$CERT_PATH"; then PINNED="1"; PIN="$(cert_pin "$CERT_PATH")"; fi
  write_config "$D/config.yaml"
  write_links
  write_client_config "$WORKDIR/client.yaml" "${PUB_IP}:${PORT}${HOP:+,$HOP}" "${USERS[0]}" "${PASSES[0]}" "127.0.0.1:1080" "127.0.0.1:10809"
  if [ "$SUB" = "1" ]; then
    SUBF="$(mktmp)/nodes.jsonl"; sub_nodes > "$SUBF"
    vsub_preview hysteria2 "$SUBF" "$WORKDIR/dry-run-sub"
  fi
  echo "--- config: $D/config.yaml ; client: $WORKDIR/client.yaml ---"
  echo "--- links ---"; cat "$WORKDIR/links.txt"
  exit 0
fi

check_coexistence
vsub_plan
install_hy
ensure_user
mkdir -p "$CONF_DIR/certs"

if [ "$REUSE" = "1" ]; then
  log "existing config found: reusing ${#EXIST_USERS[@]} user(s), passwords and certificate"
  log "(run with --force to rotate them and issue new links)"
fi
build_users
backup_existing

case "$CERT_MODE" in
  provided)    cert_provided "$CONF_DIR/certs" ;;
  letsencrypt) cert_letsencrypt "$CONF_DIR/certs" ;;
  *)           cert_selfsigned "$CONF_DIR/certs" ;;
esac
PINNED="0"; PIN=""
if is_self_signed "$CERT_PATH"; then PINNED="1"; PIN="$(cert_pin "$CERT_PATH")"; fi

write_config "$CFG"
fix_perms
write_state

write_unit
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || true
systemctl restart "$UNIT_NAME"
sleep 3
if ! systemctl is-active --quiet "$UNIT_NAME"; then
  journalctl -u "$UNIT_NAME" -n 15 --no-pager >&2 2>/dev/null || true
  rollback
  die "$UNIT_NAME did not start (config rejected?); see: journalctl -u $UNIT_NAME -n 50"
fi
log "hysteria active on udp/${PORT}"

open_firewall
apply_hop
harden_network
write_links
write_client_config "$WORKDIR/client.yaml" "${PUB_IP}:${PORT}${HOP:+,$HOP}" "${USERS[0]}" "${PASSES[0]}" "127.0.0.1:1080" "127.0.0.1:10809"
log "CLI client config written to $WORKDIR/client.yaml (socks5 :1080, http :10809)"

if [ "$SKIP_TEST" != "1" ] && ! self_test; then
  warn "config is installed but the tunnel self-test failed."
  rollback
  verify_neighbours || true
  warn "Inspect: journalctl -u $UNIT_NAME -n 50"
  exit 2
fi
verify_neighbours || warn "Hysteria2 is up, but check the other services (--check of their scripts)"
SUB_OK="1"
publish_subs || { SUB_OK="0"; warn "subscriptions are not available (the VPN itself works); see above"; }

echo
log "DONE. Hysteria2 links:"
grep -v '^#' "$WORKDIR/links.txt"
if command -v qrencode >/dev/null 2>&1; then
  echo; log "QR for ${USERS[0]}:"
  qrencode -t ANSIUTF8 "$(head -n1 "$WORKDIR/links.txt")" || true
fi
echo
log "server: ${PUB_IP}:${PORT}/udp${HOP:+  hop: $HOP}   sni: $HY_HOST   cert: $CERT_MODE"
[ "$PINNED" = "1" ] && log "pinSHA256: $PIN"
[ -n "$OBFS_PW" ] && log "obfs: salamander (masquerade disabled)" || log "masquerade: $MASQ (HTTP/3 only; TCP 443 stays Xray's)"
log "config: $CFG   links: $WORKDIR/links.txt   client: $WORKDIR/client.yaml"
[ "$HARDEN" = "1" ] && log "hardening: $SYSCTL_FILE"
[ -n "$XRAY_PORTS" ] && log "Xray untouched (tcp ${XRAY_PORTS% })"
[ -n "$TT_PORT" ] && log "TrustTunnel untouched (tcp+udp $TT_PORT)"
if [ "$SUB" = "1" ] && [ "$SUB_OK" = "1" ]; then
  echo
  log "subscriptions (one per user; v2rayN/v2rayNG/Hiddify/Happ/Streisand/Shadowrocket/NekoBox,"
  log "Clash Verge/FlClash/mihomo and sing-box apps): $WORKDIR/subscriptions.txt"
  log "subscription for ${USERS[0]}: $(vsub_url 1)"
  if command -v qrencode >/dev/null 2>&1; then
    qrencode -t ANSIUTF8 "$(vsub_url 1)" || true
  fi
fi
exit 0
