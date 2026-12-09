#!/usr/bin/env bash
# The daily Discord digest (docs/alerts.md). Root runs this from
# scripts/health-watch.sh every 5 minutes; it sends at most once a day.
#
#   scripts/digest.sh          send the digest if it's due (or the portal asked for one now)
#
# The admin portal's Settings page writes digest.env in its config folder
# (BRIDGEKEEP_PORTAL_CONFIG): enabled=yes|no, time=HH:MM on this host's clock,
# send_now=<unix seconds> for "Send one now". That file is written by the
# portal's user, so it is read here as data: a regular file, at most 256
# bytes, each value matched against a fixed pattern.
#
# When it's due, the numbers come from the portal itself (`python -m portal
# digest`: counts for the last 24 hours, how many wait in Review, and the
# portal's address), and scripts/notify.sh turns them into one message with
# fixed wording. No sender, subject or other mail content is ever sent.
#
# It is due once a day, in the first 2 hours after the chosen time, so a host
# that was off all morning doesn't send yesterday's digest in the evening.
# state/digest-last records the last one for the portal (via host.env).
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.." || exit 1

say() { printf '%s [digest] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
env_get() { [[ -f .env ]] && sed -n "s/^$1=//p" .env | tail -n1; }

cfgdir=${BRIDGEKEEP_PORTAL_CONFIG:-$(env_get BRIDGEKEEP_PORTAL_CONFIG)}
cfgdir=${cfgdir:-/var/lib/bridgekeep/portal-config}
dir=${NOTIFY_DIR:-$(env_get BRIDGEKEEP_NOTIFY_DIR)}
dir=${dir:-/var/lib/bridgekeep/notify}
state=$dir/state
WINDOW_MINUTES=${DIGEST_WINDOW_MINUTES:-120}
PORTAL_DIGEST=${DIGEST_PORTAL_CMD:-}   # tests point this at a stand-in

f=$cfgdir/digest.env
[[ -f $f && ! -L $f ]] || exit 0
(( $(stat -c %s "$f") <= 256 )) || { say "ignored digest.env: larger than 256 bytes"; exit 0; }
conf=$(head -c 256 -- "$f")
enabled=$(sed -n 's/^enabled=\(yes\|no\)$/\1/p' <<<"$conf" | tail -n1)
at=$(sed -n 's/^time=\(\([01][0-9]\|2[0-3]\):[0-5][0-9]\)$/\1/p' <<<"$conf" | tail -n1)
send_now=$(sed -n 's/^send_now=\([0-9]\{1,12\}\)$/\1/p' <<<"$conf" | tail -n1)

(umask 077 && mkdir -p "$state") || exit 0
now=$(date +%s) today=$(date +%F)
why=""
# "Send one now" from the portal: once per request, and only a fresh one.
last_now=$(cat "$state/digest-now" 2>/dev/null | tr -cd 0-9)
if [[ -n $send_now ]] && (( send_now > ${last_now:-0} && send_now <= now + 60 && now - send_now < 3600 )); then
  echo "$send_now" >"$state/digest-now"
  why="asked for from the portal"
elif [[ $enabled == yes && -n $at ]]; then
  due=$(date -d "$today $at" +%s 2>/dev/null || echo 0)
  if (( due > 0 && now >= due && now - due < WINDOW_MINUTES * 60 )) \
     && [[ $(cat "$state/digest-day" 2>/dev/null) != "$today" ]]; then
    echo "$today" >"$state/digest-day"
    why="daily at $at"
  fi
fi
[[ -n $why ]] || exit 0

# Ask the portal (it reads the analyzer's log read-only and knows its own address).
if [[ -n $PORTAL_DIGEST ]]; then
  out=$($PORTAL_DIGEST 2>/dev/null); rc=$?
else
  out=$(timeout 60 docker compose --profile portal exec -T portal python -P -m portal digest 2>/dev/null); rc=$?
fi
args=()
if (( rc != 0 )) || [[ -z $out ]]; then
  args=(portal=down)
else
  shape='^[a-z]{1,12}=[[:graph:]]{0,300}$'   # scripts/notify.sh checks each value's own pattern
  while IFS= read -r line; do
    [[ $line =~ $shape ]] && args+=("$line")
  done < <(head -c 4096 <<<"$out" | head -n 20)
fi
bash scripts/notify.sh digest "${args[@]}"
case $? in
  0) result=sent ;; 3) result=no_webhook ;; *) result=not_sent ;;
esac
[[ ${args[0]:-} == portal=down && $result == sent ]] && result=no_portal
printf '%s %s\n' "$now" "$result" >"$state/digest-last"
say "digest ($why): $result"
exit 0
