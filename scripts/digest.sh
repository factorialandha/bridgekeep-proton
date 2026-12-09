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
# digest`: counts for the last 24 hours and how many wait in Review), and
# scripts/notify.sh turns them into one message with fixed wording. The link
# to the portal is built here, from .env, never taken from the container. No
# sender, subject or other mail content is ever sent.
#
# It is due once a day, in the first 2 hours after the chosen time (also
# across midnight), so a host that was off all morning doesn't send it in the
# evening. "Send one now" is capped here too, whatever the portal allows: one
# every 15 minutes and 4 a day. state/digest-last records the last one for the
# portal (via host.env).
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
NOW_GAP=900 NOW_PER_DAY=4
PORTAL_DIGEST=${DIGEST_PORTAL_CMD:-}   # tests point this at a stand-in

# The portal owns the folder and could swap the file for a FIFO between the
# checks and the read: the read has a timeout, so health-watch never hangs.
f=$cfgdir/digest.env
[[ -f $f && ! -L $f ]] || exit 0
conf=$(timeout 5 head -c 257 -- "$f" 2>/dev/null) || exit 0
(( ${#conf} <= 256 )) || { say "ignored digest.env: larger than 256 bytes"; exit 0; }
enabled=$(sed -n 's/^enabled=\(yes\|no\)$/\1/p' <<<"$conf" | tail -n1)
at=$(sed -n 's/^time=\(\([01][0-9]\|2[0-3]\):[0-5][0-9]\)$/\1/p' <<<"$conf" | tail -n1)
send_now=$(sed -n 's/^send_now=\([1-9][0-9]\{0,11\}\)$/\1/p' <<<"$conf" | tail -n1)

(umask 077 && mkdir -p "$state") || exit 0
now=$(date +%s)
why=""
# "Send one now" from the portal: once per request, only a fresh one, and at
# most NOW_GAP apart and NOW_PER_DAY a day (state/digest-now: request, then
# the times sent).
read -r last_req _ 2>/dev/null <"$state/digest-now" || true
last_req=$(tr -cd 0-9 <<<"${last_req:-0}"); last_req=$((10#${last_req:-0}))
sent_times=$(awk -v t=$((now - 86400)) 'NR > 1 && $1 ~ /^[0-9]+$/ && $1 > t' "$state/digest-now" 2>/dev/null)
if [[ -n $send_now ]] && (( 10#$send_now > last_req && 10#$send_now <= now + 60 && now - 10#$send_now < 3600 )); then
  latest=$(tail -n1 <<<"$sent_times"); latest=${latest:-0}
  if (( $(grep -c . <<<"$sent_times") >= NOW_PER_DAY || now - latest < NOW_GAP )); then
    say "send-now asked for too often (at most one every $((NOW_GAP / 60)) minutes and $NOW_PER_DAY a day); skipped"
    { echo "$send_now"; printf '%s\n' "$sent_times" | sed '/^$/d'; } >"$state/digest-now"
  else
    { echo "$send_now"; printf '%s\n' "$sent_times" | sed '/^$/d'; echo "$now"; } >"$state/digest-now"
    why="asked for from the portal"
  fi
fi
if [[ -z $why && $enabled == yes && -n $at ]]; then
  # Today's time, or yesterday's for a time late in the evening. A time that
  # doesn't exist that day (clocks going forward) counts an hour later.
  for day in "$(date -d "$(date +%F) -1 day" +%F)" "$(date +%F)"; do
    due=$(date -d "$day $at" +%s 2>/dev/null) \
      || due=$(( $(date -d "$day 00:00" +%s 2>/dev/null || echo 0) + 10#${at%:*} * 3600 + 10#${at#*:} * 60 ))
    if (( due > 0 && now >= due && now - due < WINDOW_MINUTES * 60 )) \
       && [[ $(cat "$state/digest-day" 2>/dev/null) != "$day" ]]; then
      echo "$day" >"$state/digest-day"
      why="daily at $at"
    fi
  done
fi
[[ -n $why ]] || exit 0

# The portal's address, built here from .env (the same rule as ./bridgekeep
# status): a link in Discord never comes from a container.
port=$(env_get PORTAL_PORT | tr -cd 0-9); port=${port:-8443}
addr=$(env_get PORTAL_ADDRESS)
if [[ -z $addr ]]; then url="http://localhost:$port"
else hosts=$(env_get PORTAL_HOSTS); hosts=${hosts:-$addr}; url="https://${hosts%%,*}:$port"; fi

# Ask the portal (it reads the analyzer's log read-only and knows its own address).
# At most 4 KiB of output is kept, and a hung exec is killed.
if [[ -n $PORTAL_DIGEST ]]; then
  out=$($PORTAL_DIGEST 2>/dev/null | head -c 4096); rc=${PIPESTATUS[0]}
else
  out=$(timeout -k 5 60 docker compose --profile portal exec -T portal python -P -m portal digest 2>/dev/null | head -c 4096)
  rc=${PIPESTATUS[0]}
fi
args=()
if (( rc != 0 )) || [[ -z $out ]]; then
  args=(portal=down)
else
  shape='^[a-z]{1,12}=[[:graph:]]{0,300}$'   # scripts/notify.sh checks each value's own pattern
  while IFS= read -r line; do
    [[ $line =~ $shape && $line != url=* ]] && args+=("$line")
  done < <(head -n 20 <<<"$out")
fi
bash scripts/notify.sh digest "${args[@]}" "url=$url"
case $? in
  0) result=sent ;; 3) result=no_webhook ;; *) result=not_sent ;;
esac
[[ ${args[0]:-} == portal=down && $result == sent ]] && result=no_portal
printf '%s %s\n' "$now" "$result" >"$state/digest-last"
say "digest ($why): $result"
exit 0
