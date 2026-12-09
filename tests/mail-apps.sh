#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016  # a && ok || bad reads fine here; backticks are literal
# Tests scripts/mail-apps.sh (mail apps on the network) directly and through
# the portal's drop box (scripts/secret-requests.sh), with stand-ins for
# docker, ip, ss and curl: no Docker, no network, no Discord. Runs as any
# user, in a copy of the scripts so the checkout's .env is never touched.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD
work=$(mktemp -d)
trap '[[ -n ${KEEP:-} ]] || rm -rf -- "$work"' EXIT
repo=$work/repo
mkdir -p "$repo/scripts" "$work/bin" "$work/req" "$work/sec" "$work/cred"
cp scripts/mail-apps.sh scripts/secret-requests.sh scripts/notify.sh "$repo/scripts/"
export BRIDGEKEEP_SECRETS=$work/sec NOTIFY_DIR=$work/notify BRIDGEKEEP_SECRET_REQUESTS=$work/req \
  BRIDGEKEEP_STATUS_DIR=$work/status NOTIFY_CURL=$src/tests/notify/curl MOCK_CURL_LOG=$work/curl.log \
  PATH="$work/bin:$PATH" W=$work
PORTAL_UID=$(id -u); export PORTAL_UID
printf 'https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWx\n' >"$work/sec/discord_webhook"
printf 'me@example.org' >"$work/sec/bridge_username"
printf 'GEN-pw_123' >"$work/sec/bridge_password"
FP=$(printf 'AB:%.0s' $(seq 31))AB

# --- stand-ins ----------------------------------------------------------------
cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
# docker: just enough for scripts/mail-apps.sh. State lives in $W.
echo "docker $*" >>"$W/docker.log"
if [[ $1 == ps ]]; then cat "$W/ports" 2>/dev/null; exit 0; fi
if [[ $1 == inspect ]]; then [[ $* == *.Image* ]] && echo sha256:img || echo healthy; exit 0; fi
if [[ $1 == image ]]; then cat "$W/label" 2>/dev/null; exit 0; fi
if [[ $1 == info ]]; then echo "[name=seccomp,profile=builtin]"; exit 0; fi
[[ $1 == compose ]] || exit 1
shift
[[ $1 == --profile ]] && shift 2
case "$1 $2" in
  "ps -q")   case $3 in bridge) echo bridgecid ;; mail-apps) [[ -f $W/relay-up ]] && echo relaycid ;; esac ;;
  "up -d")   for a in "$@"; do :; done
             if [[ $a == bridge ]]; then echo "bridge restarted with MAIL_APPS=$(sed -n 's/^MAIL_APPS=//p' .env)" >>"$W/events"
             else touch "$W/relay-up"; echo "relay up" >>"$W/events"; fi ;;
  "rm -sf")  [[ -f $W/relay-up ]] && echo "relay removed" >>"$W/events"; rm -f "$W/relay-up" ;;
  "exec -T") shift 2
             case "$1 $2" in
               "bridge test") [[ -s $W/cred/bridge_password ]] ;;
               "bridge sh")   cat >"$W/cred/${*: -1}" ;;
               "mail-apps /usr/local/bin/bridgekeep-broker")
                  if [[ ${4:-} == --fingerprint ]]; then cat "$W/fp"
                  elif [[ ${4:-} == --days-left ]]; then cat "$W/days" 2>/dev/null || echo 800
                  else printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'; fi ;;
               *) exit 1 ;;
             esac ;;
  *) exit 1 ;;
esac
EOF
cat >"$work/bin/ip" <<'EOF'
#!/bin/sh
case "$*" in
  "-4 route get 1.1.1.1") echo "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0" ;;
  "-4 -o addr show") printf '1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global eth0\n'
                     printf '3: docker0    inet 172.17.0.1/16 scope global docker0\n4: wg0    inet 10.8.0.2/24 scope global wg0\n'
                     printf '5: tailscale0    inet 100.101.1.2/32 scope global tailscale0\n6: eth9    inet 203.0.113.7/24 scope global eth9\n'
                     printf '8: proton0    inet 10.2.0.2/32 scope global proton0\n9: vpn7    inet 10.66.0.2/24 scope global vpn7\n'
                     printf '10: ens9    inet 10.2.0.9/32 scope global ens9\n'
                     cat "$W/more-addrs" 2>/dev/null ;;
esac
EOF
printf '#!/bin/sh\ncat "$W/listening" 2>/dev/null\n' >"$work/bin/ss"
# A fake /sys/class/net: wired and Wi-Fi links are type 1 (Ethernet) with
# BROADCAST (0x2) and no POINTOPOINT (0x10); VPN links are not.
export BRIDGEKEEP_SYSFS_NET=$work/sysnet
link() { mkdir -p "$work/sysnet/$1"; echo "$2" >"$work/sysnet/$1/type"; echo "$3" >"$work/sysnet/$1/flags"; }
link eth0 1 0x1003; link eth1 1 0x1003; link eth9 1 0x1003; link ens9 1 0x1003
link wg0 65534 0x1091; link proton0 65534 0x1091; link tailscale0 65534 0x10d1
link vpn7 1 0x1003; : >"$work/sysnet/vpn7/tun_flags"   # a tap-style VPN under an unknown name
chmod +x "$work/bin/docker" "$work/bin/ip" "$work/bin/ss"
printf '%s\n' "$FP" >"$work/fp"
echo 1 >"$work/label"   # the Bridge image has the relay

fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }
st() { sed -n "s/^$1=//p" "$work/status/mail-apps.env"; }
envv() { sed -n "s/^$1=//p" "$repo/.env"; }
ma() { (cd "$repo" && bash scripts/mail-apps.sh "$@") 2>"$work/err"; }
request() { # NAME action id
  printf 'secret=mail_apps\naction=%s\nid=%s\n' "$2" "$3" >"$work/req/$1.tmp"; mv "$work/req/$1.tmp" "$work/req/$1.req"
}
apply() { (cd "$repo" && bash scripts/secret-requests.sh apply) 2>"$work/err"; }

# 1. Off by default; sync says so and starts nothing.
ma sync
[[ $(st state) == off && ! -f $work/relay-up ]] && ok "off until turned on" || bad "sync while off"

# 2. On: address, ports, Bridge restarted once, relay up, certificate published, alert sent.
printf 'LISTEN 0 4096 0.0.0.0:993 0.0.0.0:*\n' >"$work/listening"   # 993 is taken (ss -ltnH)
ma on || { bad "on failed"; cat "$work/err"; }
[[ $(envv MAIL_APPS) == on && $(envv MAIL_APPS_ADDRESS) == 192.168.1.20 && $(envv MAIL_APPS_IMAP_PORT) == 1993 && $(envv MAIL_APPS_SMTP_PORT) == 465 ]] \
  && ok "LAN address picked; 993 in use so IMAP is on 1993; SMTP on 465" || { bad "on: .env"; cat "$repo/.env"; }
[[ $(envv MAIL_APPS_NAMES) == *.local,*,192.168.1.20 ]] && ok "certificate names: NAME.local, NAME, address" || bad "names $(envv MAIL_APPS_NAMES)"
[[ $(grep -c 'bridge restarted with MAIL_APPS=on' "$work/events") == 1 && -f $work/relay-up ]] && ok "Bridge restarted once, relay up" || bad "events: $(cat "$work/events")"
[[ $(st state) == on && $(st running) == yes && $(st fingerprint) == "$FP" && $(st imap_port) == 1993 && $(st result) == ok ]] \
  && ok "status file: on, running, fingerprint" || { bad "status"; cat "$work/status/mail-apps.env"; }
[[ $(stat -c %a "$work/status/mail-apps.env") == 640 && $(stat -c %a "$work/status") == 750 && $(head -n1 "$work/status/mail-apps-cert.pem") == "-----BEGIN CERTIFICATE-----" ]] \
  && ok "status folder 0750, file 0640, certificate published" || bad "status files"
[[ $(st addresses) == 192.168.1.20 ]] && ok "only the home-network address is offered (not docker0, wg0, tailscale0, proton0, a /32, a tun/tap link or a public one)" || bad "addresses: $(st addresses)"
[[ $(cat "$work/cred/bridge_password") == GEN-pw_123 && $(cat "$work/cred/bridge_username") == me@example.org ]] \
  && ok "host's saved sign-in copied for the portal's Show password" || bad "credential not seeded"
grep -rq GEN-pw_123 "$work/status" "$work/err" "$work/docker.log" "$MOCK_CURL_LOG" && bad "password leaked" || ok "password not in status, logs or alert"
grep -q 'Mail apps on your home network are on' "$MOCK_CURL_LOG" && ! grep -q 192.168 "$MOCK_CURL_LOG" \
  && ok "alert once on, without the address" || bad "alert ($(cat "$MOCK_CURL_LOG" 2>/dev/null))"
grep -q '0.0.0.0' "$repo/.env" && bad "0.0.0.0 in .env" || ok "never 0.0.0.0"

# 3. Ports stay once chosen; sync restarts a relay that stopped; no Bridge restart.
# An old certificate gets the relay restarted for a new one.
echo 12 >"$work/days"; : >"$work/events"
ma sync
grep -q "relay up" "$work/events" && ok "certificate near its end: relay restarted" || bad "no renewal"
rm -f "$work/days"
: >"$work/events"; rm -f "$work/listening" "$work/relay-up"
ma sync
[[ -f $work/relay-up && $(envv MAIL_APPS_IMAP_PORT) == 1993 && $(grep -c bridge "$work/events") == 0 ]] \
  && ok "sync: relay started again, ports kept, Bridge left alone" || bad "sync while on: $(cat "$work/events")"

# 4. Off: relay removed, Bridge restarted without it, certificate gone, alert.
: >"$work/events"; rm -f "$MOCK_CURL_LOG"
ma off
[[ $(envv MAIL_APPS) == off && ! -f $work/relay-up && $(st state) == off && ! -e $work/status/mail-apps-cert.pem ]] \
  && ok "off: relay removed, certificate withdrawn" || bad "off"
grep -q 'bridge restarted with MAIL_APPS=off' "$work/events" && grep -q 'Mail apps on your home network are off' "$MOCK_CURL_LOG" \
  && ok "Bridge restarted without the relay's SMTP; alert sent" || bad "off events"

# 5. Bad addresses are refused and leave it off.
ma on 10.9.9.9 && bad "accepted an address that isn't this host's" || true
[[ $(envv MAIL_APPS) == off && $(st result) == "refused: 10.9.9.9 isn't one of this computer's addresses." ]] \
  && ok "foreign address refused, still off" || bad "foreign address: $(st result)"
for a in 0.0.0.0 127.0.0.1 203.0.113.7 'x; rm -rf /'; do
  ma on "$a" && bad "accepted $a" || true
done
[[ $(envv MAIL_APPS) == off ]] && ok "0.0.0.0, loopback, a public address and junk refused" || bad "junk address accepted"
ma on 10.8.0.2 --portal && bad "portal could pick a VPN address" || true
[[ $(envv MAIL_APPS) == off && $(st result) == refused:* ]] && ok "the portal can't pick a VPN address" || bad "VPN address from the portal"
ma on 10.66.0.2 --portal && bad "portal could pick a tun/tap address" || true
[[ $(envv MAIL_APPS) == off ]] && ok "a VPN link under an unknown name is refused (by link type)" || bad "tun/tap address from the portal"
ma on 100.101.1.2 && [[ $(envv MAIL_APPS_ADDRESS) == 100.101.1.2 ]] && ok "a VPN address typed on the host is allowed" || bad "explicit Tailscale address"
ma off
# Two home networks: no guessing; the caller chooses.
printf '7: eth1    inet 10.0.0.5/24 scope global eth1\n' >"$work/more-addrs"
envset_portal() { sed -i '/^PORTAL_ADDRESS=/d' "$repo/.env"; [[ -z $1 ]] || echo "PORTAL_ADDRESS=$1" >>"$repo/.env"; }
envset_portal ""
ma on && bad "guessed between two networks" || true
[[ $(st result) == "refused: This computer has more than one home-network address. Choose one." && $(st addresses) == 10.0.0.5,192.168.1.20 ]] \
  && ok "two networks: refused with both offered" || bad "two networks: $(st result) / $(st addresses)"
envset_portal 10.0.0.5
ma on && [[ $(envv MAIL_APPS_ADDRESS) == 10.0.0.5 ]] && ok "the portal's own address wins" || bad "portal address not used"
ma off; envset_portal ""; rm -f "$work/more-addrs"
# An image from before the relay: refused before Bridge is touched.
echo "" >"$work/label"; : >"$work/events"
ma on && bad "turned on with an old image" || true
[[ $(st result) == "refused: This Bridgekeep is too old"* && $(grep -c bridge "$work/events") == 0 ]] && ok "old image refused, Bridge left alone" || bad "old image: $(st result)"
echo 1 >"$work/label"

# 6. Through the portal's drop box, with the id passed on. On at most once per
# 2 minutes; off (the safe direction) any time.
rm -f "$work/notify/state/secret-last-mail_apps"
request a on 0000aaaa; apply
[[ $(envv MAIL_APPS) == on && $(st id) == 0000aaaa && $(st result) == ok ]] && ok "portal request: on, with its id" || { bad "drop box on"; cat "$work/err"; }
request b off 0000bbbb; apply
[[ $(envv MAIL_APPS) == off && $(st id) == 0000bbbb ]] && ok "off straight after on is allowed" || bad "off refused: $(st result)"
request b2 on 0000bbb2; apply
[[ $(envv MAIL_APPS) == off && $(st id) == 0000bbb2 && $(st result) == refused:* ]] \
  && ok "on again within 2 minutes refused" || bad "rate limit: $(st result)"
rm -f "$work/notify/state/secret-last-mail_apps"
printf 'secret=mail_apps\naction=on\nid=0000cccc\naddress=10.8.0.2\n' >"$work/req/c.req"; apply
[[ $(envv MAIL_APPS) == off && $(st result) == refused:* ]] && ok "portal request for a VPN address refused" || bad "portal VPN: $(st result)"
rm -f "$work/notify/state/secret-last-mail_apps"
printf 'secret=mail_apps\naction=on\nid=0000ccc2\naddress=192.168.1.20\n' >"$work/req/c2.req"; apply
[[ $(envv MAIL_APPS) == on && $(envv MAIL_APPS_ADDRESS) == 192.168.1.20 ]] && ok "portal request with a chosen address" || bad "portal address: $(st result)"
request c3 off 0000ccc3; apply
[[ $(envv MAIL_APPS) == off ]] && ok "portal request: off" || bad "drop box off"
rm -f "$MOCK_CURL_LOG"
printf 'secret=mail_apps_shown\naction=shown\nid=0000eeee\n' >"$work/req/e.req"; apply
grep -q "password for mail apps was shown" "$MOCK_CURL_LOG" && ok "alert when the password is shown" || bad "no alert for a shown password"
printf 'secret=mail_apps\naction=everything\nid=0000dddd\n' >"$work/req/d.req"; rm -f "$work/notify/state/secret-last-mail_apps"; apply
[[ $(envv MAIL_APPS) == off ]] && ok "unknown action ignored" || bad "unknown action"

# 7. Status, for people.
[[ $(ma status | head -n1) == "Mail apps on the network: off" ]] && ok "status: off" || bad "status"

echo
if ((fails)); then echo "$fails failed"; exit 1; fi
echo "all passed"
