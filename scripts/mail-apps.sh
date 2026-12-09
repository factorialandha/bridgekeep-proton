#!/usr/bin/env bash
# Mail apps on your network (docs/mail-apps.md): turn the TLS-only relay in
# front of Bridge's IMAP and SMTP on or off. Root, from the checkout.
#
#   scripts/mail-apps.sh on [ADDRESS]   publish on ADDRESS (see "Which address" below)
#   scripts/mail-apps.sh off
#   scripts/mail-apps.sh sync           every watch round: keep the relay running (and its
#                                       certificate fresh) while on, and the status file current
#   scripts/mail-apps.sh status         for people
#   scripts/mail-apps.sh refuse REASON  record that a portal request was refused
#   --id ID       the portal request's id, reported back in the status file
#   --portal      the request came from the portal: ADDRESS must be one it was offered
#
# Which address: one of this host's private home-network addresses (10/8,
# 172.16/12, 192.168/16), never one on a VPN or container interface, never
# 0.0.0.0. The status file lists them (addresses=) so the portal can offer a
# choice. Without ADDRESS: the portal's own network address if it is one of
# them, else the only one; with several, the caller must choose. Only an
# ADDRESS typed on the host may be a VPN address (e.g. Tailscale's 100.64/10).
#
# The portal asks through its drop box (scripts/secret-requests.sh, request
# mail_apps on|off), which calls this with --id. The outcome goes to
# $BRIDGEKEEP_STATUS_DIR/mail-apps.env (0640, group 10003: no secrets in it)
# and, while on, the relay's certificate to mail-apps-cert.pem beside it.
#
# Turning it on or off restarts Bridge once (about a minute without mail):
# its mail-apps forwarders and the portal's "show password" follow
# MAIL_APPS. Every change goes to Discord. One run at a time (a lock).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

say() { printf '%s [mail-apps] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
env_get() { [[ -f .env ]] && sed -n "s/^$1=//p" .env | tail -n1; return 0; }
env_set() { # KEY VALUE (empty removes); new .env files are 0600, like ./bridgekeep's
  local tmp
  [[ -f .env ]] || (umask 077 && : >.env)
  tmp=$(mktemp .env.XXXXXX)
  grep -v "^$1=" .env >"$tmp" || true
  [[ -n $2 ]] && printf '%s=%s\n' "$1" "$2" >>"$tmp"
  chmod --reference=.env "$tmp" 2>/dev/null || chmod 600 "$tmp"
  mv -f -- "$tmp" .env
}

sec=${BRIDGEKEEP_SECRETS:-$(env_get BRIDGEKEEP_SECRETS)}; sec=${sec:-/etc/bridgekeep/secrets}
status_dir=${BRIDGEKEEP_STATUS_DIR:-/var/lib/bridgekeep/status}
PORTAL_UID=${PORTAL_UID:-10003}
dc=(docker compose)
id='' portal=false

# One run at a time: the portal's request, the watch round and the host
# command all rewrite .env. Not the watch's own lock (fd 9, held by our parent).
lock=/run/bridgekeep-mail-apps.lock
[[ $(id -u) == 0 ]] || lock=${TMPDIR:-/tmp}/bridgekeep-mail-apps.$(id -u).lock
take_lock() {
  exec 8>>"$lock"
  flock -w 600 8 || { say "another mail-apps run is still going"; exit 1; }
}

# --- status file ------------------------------------------------------------

put_status() { # KEY VALUE ...: replaces the whole file with these keys and ts
  local out k v
  if install -d -m 0750 "$status_dir" 2>/dev/null; then chgrp "$PORTAL_UID" "$status_dir" 2>/dev/null || true; else return 0; fi
  out=$(mktemp "$status_dir/.mail-apps.env.XXXXXX") || return 0
  chgrp "$PORTAL_UID" "$out" 2>/dev/null || true
  while (( $# >= 2 )); do
    k=$1 v=$(LC_ALL=C tr -cd "A-Za-z0-9 ._:,()/+'-" <<<"$2" | cut -c1-200); shift 2
    printf '%s=%s\n' "$k" "$v" >>"$out"
  done
  printf 'ts=%s\n' "$(date +%s)" >>"$out"
  if ! { chmod 640 "$out" && mv -f -- "$out" "$status_dir/mail-apps.env"; }; then rm -f -- "$out"; fi
}
last() { [[ -f $status_dir/mail-apps.env ]] || return 0; sed -n "s/^$1=//p" "$status_dir/mail-apps.env" | head -n1; }

# --- addresses and ports ------------------------------------------------------

is_ipv4() { [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] && (( BASH_REMATCH[1] < 256 && BASH_REMATCH[2] < 256 && BASH_REMATCH[3] < 256 && BASH_REMATCH[4] < 256 )); }
is_private() { [[ $1 =~ ^10\. || $1 =~ ^192\.168\. || $1 =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]]; }
is_cgnat() { [[ $1 =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\. ]]; }
# "IFACE ADDRESS PREFIX" for every IPv4 address of this host.
host_addrs() { { ip -4 -o addr show 2>/dev/null || true; } | awk '{split($4, a, "/"); print $2, a[1], a[2]}'; }
sysnet=${BRIDGEKEEP_SYSFS_NET:-/sys/class/net}
# A real LAN link, whatever it's called: Ethernet type, not a tun device,
# broadcast and not point-to-point. WireGuard and other VPNs (ProtonVPN's
# proton0, NordVPN's nordlynx, ...) fail this.
lan_link() {
  local d=$sysnet/${1%%@*} t f
  [[ -r $d/type && -r $d/flags && ! -e $d/tun_flags ]] || return 1
  read -r t <"$d/type"; read -r f <"$d/flags"
  [[ $t == 1 && $f =~ ^0x[0-9a-fA-F]+$ ]] || return 1
  (( (f & 0x2) && !(f & 0x10) ))
}
# Home-network candidates: private, on a real LAN link, not a container or
# virtual bridge, not a /31 or /32.
candidates() {
  local ifc a len
  while read -r ifc a len; do
    [[ $ifc =~ ^(lo|docker|br-|veth|virbr|wg|tun|tap|tailscale|zt|nebula|cni|flannel|cali|podman|lxc|vnet|proton|nordlynx) ]] && continue
    # A /31 or /32 is a point-to-point or VPN address, never a home network.
    if ! [[ $len =~ ^[0-9]+$ ]] || (( len >= 31 )); then continue; fi
    lan_link "$ifc" || continue
    if is_ipv4 "$a" && is_private "$a"; then printf '%s\n' "$a"; fi
  done < <(host_addrs) | sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n
}
local_address() { host_addrs | awk '{print $2}' | grep -xF -- "$1" >/dev/null; }
ports_in_use() {
  { if command -v ss >/dev/null 2>&1; then ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*://'; fi
    docker ps -a --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -v -- '-mail-apps-' \
      | tr ',' '\n' | sed -n 's/.*:\([0-9]*\)->.*/\1/p'
  } | sort -un
}
pick_port() { # KEY FIRST ALT...: keep the saved port while it's free; else the first free one
  local p used saved
  saved=$(env_get "$1"); shift
  # Our own running relay holds its ports: don't count them as taken.
  if relay_running; then used=''; else used=$(ports_in_use); fi
  if [[ -n $saved ]] && ! grep -qx "$saved" <<<"$used"; then printf '%s' "$saved"; return; fi
  for p in "$@"; do grep -qx "$p" <<<"$used" || { printf '%s' "$p"; return; }; done
  return 1
}

# --- Docker -----------------------------------------------------------------

relay_id() { "${dc[@]}" --profile mail-apps ps -q mail-apps 2>/dev/null | head -n1; }
relay_running() { [[ -n $(relay_id) ]]; }
relay_health() { # healthy | starting | unhealthy | restarting | ... | absent
  local cid; cid=$(relay_id)
  [[ -n $cid ]] || { echo absent; return; }
  docker inspect -f '{{if eq .State.Status "running"}}{{if .State.Health}}{{.State.Health.Status}}{{else}}running{{end}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || echo absent
}
bridge_wait() { # until Bridge's container is healthy (3 min)
  local i cid st
  for ((i = 0; i < 90; i++)); do
    cid=$("${dc[@]}" ps -q bridge 2>/dev/null | head -n1)
    st=$([[ -n $cid ]] && docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || true)
    [[ $st == healthy || $st == running ]] && return 0
    sleep 2
  done
  return 1
}
restart_bridge() { "${dc[@]}" up -d --no-deps bridge >/dev/null 2>&1 && bridge_wait; }
# The relay ships in the Bridge image from this version on: an image built
# before it would run the sign-in broker instead and restart forever.
image_has_relay() {
  local cid img
  cid=$("${dc[@]}" ps -q bridge 2>/dev/null | head -n1)
  [[ -n $cid ]] || return 1
  img=$(docker inspect -f '{{.Image}}' "$cid" 2>/dev/null) || return 1
  [[ $(docker image inspect -f '{{index .Config.Labels "io.bridgekeep.mail-apps"}}' "$img" 2>/dev/null) == 1 ]]
}

# The portal shows the password the sign-in broker saved. After a sign-in on
# the host (./bridgekeep relogin) only the host's secrets folder has it; copy
# it, unchanged, to where the broker and imap-proxy already look for it.
seed_credential() {
  "${dc[@]}" exec -T bridge test -s /run/bridge-credential/bridge_password 2>/dev/null && return 0
  [[ -s $sec/bridge_password && -s $sec/bridge_username && ! -L $sec/bridge_password && ! -L $sec/bridge_username ]] || return 0
  local f
  for f in bridge_username bridge_password; do
    # shellcheck disable=SC2016  # expands in the container
    "${dc[@]}" exec -T bridge sh -c 'umask 337 && t=$(mktemp /run/bridge-credential/.tmp-XXXXXX) && cat >"$t" && chgrp 10011 "$t" && chmod 0440 "$t" && mv -f "$t" "/run/bridge-credential/$1"' sh "$f" <"$sec/$f" \
      || { say "could not copy the saved sign-in for the portal"; return 1; }
  done
  say "copied the host's saved sign-in to Bridge's credential volume (for the portal's Show password)"
}

relay_cert() { "${dc[@]}" --profile mail-apps exec -T mail-apps /usr/local/bin/bridgekeep-broker relay-cert "$@" 2>/dev/null; }
publish_cert() { # the relay's certificate and fingerprint, for the portal
  local fp pem tmp
  fp=$(relay_cert --fingerprint) || return 1
  [[ $fp =~ ^([0-9A-F]{2}:){31}[0-9A-F]{2}$ ]] || return 1
  pem=$(relay_cert) || return 1
  [[ $pem == "-----BEGIN CERTIFICATE-----"*"-----END CERTIFICATE-----" && ${#pem} -lt 8192 ]] || return 1
  tmp=$(mktemp "$status_dir/.mail-apps-cert.XXXXXX") || return 1
  chgrp "$PORTAL_UID" "$tmp" 2>/dev/null || true
  if ! { printf '%s\n' "$pem" >"$tmp" && chmod 640 "$tmp" && mv -f -- "$tmp" "$status_dir/mail-apps-cert.pem"; }; then
    rm -f -- "$tmp"; return 1
  fi
  printf '%s' "$fp"
}

# The alert says on, off or failed; never the address (it goes to Discord).
notify() { bash scripts/notify.sh send mail_apps_changed "$1" 2>&1 | sed 's/^/  /' >&2 || true; }

addresses() { candidates | paste -sd, -; }
on_status() { # RESULT FINGERPRINT
  local h; h=$(relay_health)
  put_status state on address "$(env_get MAIL_APPS_ADDRESS)" imap_port "$(env_get MAIL_APPS_IMAP_PORT)" \
    smtp_port "$(env_get MAIL_APPS_SMTP_PORT)" names "$(env_get MAIL_APPS_NAMES)" fingerprint "$2" \
    since "$(env_get MAIL_APPS_SINCE)" running "$([[ $h == healthy ]] && echo yes || echo no)" health "$h" \
    addresses "$(addresses)" id "$id" result "$1"
}
off_status() { # RESULT
  rm -f -- "$status_dir/mail-apps-cert.pem"
  put_status state off address "$(env_get MAIL_APPS_ADDRESS)" imap_port "$(env_get MAIL_APPS_IMAP_PORT)" \
    smtp_port "$(env_get MAIL_APPS_SMTP_PORT)" addresses "$(addresses)" id "$id" result "$1"
}
fail_on() { # REASON (a sentence the portal shows as is): back to off, and say why
  say "not turned on: $1"
  "${dc[@]}" --profile mail-apps rm -sf mail-apps >/dev/null 2>&1 || true
  if [[ $(env_get MAIL_APPS) == on ]]; then
    env_set MAIL_APPS off; env_set MAIL_APPS_SINCE ""; restart_bridge || true
    notify failed
  fi
  off_status "refused: $1"
  return 1
}

choose_address() { # ADDRESS-OR-EMPTY -> prints the address, or a reason, and fails
  local want=$1 c n portal_addr
  c=$(candidates); n=$(grep -c . <<<"$c" || true)
  if [[ -n $want ]]; then
    is_ipv4 "$want" || { echo "That isn't a network address."; return 1; }
    if $portal; then
      grep -qxF -- "$want" <<<"$c" || { echo "$want isn't one of this computer's home-network addresses."; return 1; }
    else
      local_address "$want" || { echo "$want isn't one of this computer's addresses."; return 1; }
      is_private "$want" || is_cgnat "$want" || { echo "$want isn't a private address, and mail apps stay off the internet."; return 1; }
    fi
    printf '%s' "$want"; return 0
  fi
  portal_addr=$(env_get PORTAL_ADDRESS)
  if [[ -n $portal_addr ]] && grep -qxF -- "$portal_addr" <<<"$c"; then printf '%s' "$portal_addr"; return 0; fi
  case $n in
    0) echo "Bridgekeep couldn't find this computer's home-network address."; return 1 ;;
    1) printf '%s' "$c"; return 0 ;;
    *) echo "This computer has more than one home-network address. Choose one."; return 1 ;;
  esac
}

# --- commands ---------------------------------------------------------------

cmd_on() {
  local addr imap smtp name names fp why was i
  if ! why=$(choose_address "${1:-}"); then fail_on "$why"; return 1; fi
  addr=$why
  image_has_relay || { fail_on "This Bridgekeep is too old for mail apps. Update it first (the Status page says how)."; return 1; }
  if docker info -f "{{.SecurityOptions}}" 2>/dev/null | grep rootless >/dev/null; then
    fail_on "Docker runs rootless here, so mail apps can't tell home devices from others."; return 1
  fi
  imap=$(pick_port MAIL_APPS_IMAP_PORT 993 1993 2993) || { fail_on "The mail ports this needs (993, 1993, 2993) are all in use on this computer."; return 1; }
  smtp=$(pick_port MAIL_APPS_SMTP_PORT 465 1465 2465) || { fail_on "The mail ports this needs (465, 1465, 2465) are all in use on this computer."; return 1; }
  name=$(hostname -s 2>/dev/null || hostname)
  names=$addr
  [[ $name =~ ^[A-Za-z0-9-]{1,63}$ ]] && names="$name.local,$name,$addr"
  env_set MAIL_APPS_ADDRESS "$addr"; env_set MAIL_APPS_IMAP_PORT "$imap"; env_set MAIL_APPS_SMTP_PORT "$smtp"
  env_set MAIL_APPS_NAMES "$names"
  was=$(env_get MAIL_APPS)
  [[ $was == on ]] || env_set MAIL_APPS_SINCE "$(date +%s)"
  env_set MAIL_APPS on
  if [[ $was != on ]]; then
    say "restarting Bridge with forwarders for the relay (about a minute without mail)"
    restart_bridge || { fail_on "Bridge didn't restart properly. The Status page shows what's wrong."; return 1; }
  fi
  seed_credential || true
  "${dc[@]}" --profile mail-apps up -d --no-deps --force-recreate mail-apps >/dev/null 2>&1 \
    || { fail_on "The mail-apps service didn't start. The Status page shows what's wrong."; return 1; }
  for ((i = 0; i < 15; i++)); do [[ $(relay_health) == healthy ]] && break; sleep 2; done
  fp=$(publish_cert) || fp=''
  on_status ok "$fp"
  [[ $was == on ]] || notify on
  say "on: IMAP $addr:$imap and SMTP $addr:$smtp, TLS only (certificate ${fp:-not read yet})"
}

cmd_off() {
  "${dc[@]}" --profile mail-apps rm -sf mail-apps >/dev/null 2>&1 || true
  if [[ $(env_get MAIL_APPS) == on ]]; then
    env_set MAIL_APPS off; env_set MAIL_APPS_SINCE ""
    say "restarting Bridge without the relay's forwarders (about a minute without mail)"
    restart_bridge || say "Bridge did not come back healthy (./bridgekeep doctor)"
    notify off
  fi
  off_status ok
  say "off: nothing is published for mail apps"
}

cmd_sync() {
  local fp days
  id=$(last id)
  if [[ $(env_get MAIL_APPS) != on ]]; then
    if relay_running; then "${dc[@]}" --profile mail-apps rm -sf mail-apps >/dev/null 2>&1 || true; fi
    off_status "$(last result)"
    return 0
  fi
  if ! relay_running; then
    "${dc[@]}" --profile mail-apps up -d --no-deps mail-apps >/dev/null 2>&1 || say "the relay is not running and did not start"
  else
    # The relay renews its certificate when it starts: restart it in good time.
    days=$(relay_cert --days-left || true)
    if [[ $days =~ ^-?[0-9]+$ ]] && (( days < 30 )); then
      say "the relay's certificate ends in $days days: restarting it for a new one (mail apps will ask to trust it again)"
      "${dc[@]}" --profile mail-apps up -d --no-deps --force-recreate mail-apps >/dev/null 2>&1 || true
      sleep 3
    fi
  fi
  seed_credential || true
  fp=$(publish_cert) || fp=$(last fingerprint)
  on_status "$(last result)" "$fp"
}

cmd_status() {
  if [[ $(env_get MAIL_APPS) != on ]]; then
    local a; a=$(addresses)
    echo "Mail apps on the network: off"
    echo "  Home-network addresses here: ${a:-none found}"
    return 0
  fi
  local names; names=$(env_get MAIL_APPS_NAMES)
  echo "Mail apps on the network: on ($(relay_health))"
  echo "  Server: ${names%%,*} or $(env_get MAIL_APPS_ADDRESS)"
  echo "  IMAP port $(env_get MAIL_APPS_IMAP_PORT), SMTP port $(env_get MAIL_APPS_SMTP_PORT), both SSL/TLS"
  [[ -n $(last fingerprint) ]] && echo "  Certificate SHA-256 $(last fingerprint)"
  return 0
}

args=()
while (($#)); do
  case $1 in
    --id) [[ ${2:-} =~ ^[0-9a-f]{8,32}$ ]] && id=$2; shift 2 ;;
    --portal) portal=true; shift ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]}"
[[ ${1:-} == status ]] || take_lock
case ${1:-} in
  on)     cmd_on "${2:-}" ;;
  off)    cmd_off ;;
  sync)   cmd_sync ;;
  status) cmd_status ;;
  refuse) # keep the current state; only the result and id change
          if [[ $(env_get MAIL_APPS) == on ]]; then on_status "refused: ${2:-}" "$(last fingerprint)"; else off_status "refused: ${2:-}"; fi ;;
  *)      echo "usage: $0 on [ADDRESS] | off | sync | status | refuse REASON" >&2; exit 2 ;;
esac
