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
if [[ $1 == inspect ]]; then echo healthy; exit 0; fi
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
  "-4 -o addr show") printf '1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global eth0\n' ;;
esac
EOF
printf '#!/bin/sh\ncat "$W/listening" 2>/dev/null\n' >"$work/bin/ss"
chmod +x "$work/bin/docker" "$work/bin/ip" "$work/bin/ss"
printf '%s\n' "$FP" >"$work/fp"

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
[[ $(stat -c %a "$work/status/mail-apps.env") == 644 && $(head -n1 "$work/status/mail-apps-cert.pem") == "-----BEGIN CERTIFICATE-----" ]] \
  && ok "status file 0644, certificate published" || bad "status files"
[[ $(cat "$work/cred/bridge_password") == GEN-pw_123 && $(cat "$work/cred/bridge_username") == me@example.org ]] \
  && ok "host's saved sign-in copied for the portal's Show password" || bad "credential not seeded"
grep -rq GEN-pw_123 "$work/status" "$work/err" "$work/docker.log" "$MOCK_CURL_LOG" && bad "password leaked" || ok "password not in status, logs or alert"
grep -q 'Mail apps on your network: `turning on, IMAP 192.168.1.20:1993 and SMTP 192.168.1.20:465`' "$MOCK_CURL_LOG" \
  && ok "alert before turning on" || bad "no alert ($(cat "$MOCK_CURL_LOG" 2>/dev/null))"
grep -q '0.0.0.0' "$repo/.env" && bad "0.0.0.0 in .env" || ok "never 0.0.0.0"

# 3. Ports stay once chosen; sync restarts a relay that stopped; no Bridge restart.
: >"$work/events"; rm -f "$work/listening" "$work/relay-up"
ma sync
[[ -f $work/relay-up && $(envv MAIL_APPS_IMAP_PORT) == 1993 && $(grep -c bridge "$work/events") == 0 ]] \
  && ok "sync: relay started again, ports kept, Bridge left alone" || bad "sync while on: $(cat "$work/events")"

# 4. Off: relay removed, Bridge restarted without it, certificate gone, alert.
: >"$work/events"; rm -f "$MOCK_CURL_LOG"
ma off
[[ $(envv MAIL_APPS) == off && ! -f $work/relay-up && $(st state) == off && ! -e $work/status/mail-apps-cert.pem ]] \
  && ok "off: relay removed, certificate withdrawn" || bad "off"
grep -q 'bridge restarted with MAIL_APPS=off' "$work/events" && grep -q 'turned off' "$MOCK_CURL_LOG" \
  && ok "Bridge restarted without the relay's SMTP; alert sent" || bad "off events"

# 5. Bad addresses are refused and leave it off.
ma on 10.9.9.9 && bad "accepted an address that isn't this host's" || true
[[ $(envv MAIL_APPS) == off && $(st result) == "refused: 10.9.9.9 is not one of this hosts addresses" ]] \
  && ok "foreign address refused, still off" || bad "foreign address: $(st result)"
for a in 0.0.0.0 127.0.0.1 'x; rm -rf /'; do
  ma on "$a" && bad "accepted $a" || true
done
[[ $(envv MAIL_APPS) == off ]] && ok "0.0.0.0, loopback and junk refused" || bad "junk address accepted"

# 6. Through the portal's drop box, with the id passed on; at most one change per 2 minutes.
rm -f "$work/notify/state/secret-last-mail_apps"
request a on 0000aaaa; apply
[[ $(envv MAIL_APPS) == on && $(st id) == 0000aaaa && $(st result) == ok ]] && ok "portal request: on, with its id" || { bad "drop box on"; cat "$work/err"; }
request b off 0000bbbb; apply
[[ $(envv MAIL_APPS) == on && $(st id) == 0000bbbb && $(st result) == refused:* && $(st state) == on ]] \
  && ok "second change within 2 minutes refused, still on" || bad "rate limit: $(st result)"
rm -f "$work/notify/state/secret-last-mail_apps"
request c off 0000cccc; apply
[[ $(envv MAIL_APPS) == off && $(st id) == 0000cccc ]] && ok "portal request: off" || bad "drop box off"
printf 'secret=mail_apps\naction=everything\nid=0000dddd\n' >"$work/req/d.req"; rm -f "$work/notify/state/secret-last-mail_apps"; apply
[[ $(envv MAIL_APPS) == off ]] && ok "unknown action ignored" || bad "unknown action"

# 7. Status, for people.
[[ $(ma status) == "Mail apps on the network: off" ]] && ok "status: off" || bad "status"

echo
if ((fails)); then echo "$fails failed"; exit 1; fi
echo "all passed"
