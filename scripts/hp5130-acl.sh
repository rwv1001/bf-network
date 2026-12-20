#!/bin/sh
set -eu

MODE="normal"
ACTION=""
IP_ADDRESS=""

case "${1:-}" in
  --worker)
    MODE="worker"
    ;;
  --apply)
    MODE="apply"
    ACTION="${2:-}"
    IP_ADDRESS="${3:-}"
    ;;
  --apply-batch)
    MODE="apply-batch"
    BATCH_FILE="${2:-}"
    ;;
  -h|--help)
    echo "Usage: $0 {block|unblock} <ip_address> | --worker | --apply {block|unblock} <ip_address>" >&2
    exit 0
    ;;
  *)
    MODE="normal"
    ACTION="${1:-}"
    IP_ADDRESS="${2:-}"
    ;;
esac

if [ "$MODE" != "worker" ] && [ "$MODE" != "apply-batch" ]; then
  if [ -z "$ACTION" ] || [ -z "$IP_ADDRESS" ]; then
    echo "Usage: $0 {block|unblock} <ip_address> | --worker | --apply {block|unblock} <ip_address> | --apply-batch <file>" >&2
    exit 1
  fi
  case "$ACTION" in
    block|unblock) ;;
    *) echo "Invalid action: $ACTION" >&2; exit 1 ;;
  esac
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SELF_SCRIPT="$SCRIPT_DIR/$(basename "$0")"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEFAULT_KEY_PATH="/keys/id_rsa"
if [ -f "/home/admin/.ssh/id_rsa" ]; then
  DEFAULT_KEY_PATH="/home/admin/.ssh/id_rsa"
elif [ -f "$BASE_DIR/keys/hp5130_id_rsa" ]; then
  DEFAULT_KEY_PATH="$BASE_DIR/keys/hp5130_id_rsa"
fi

SWITCH_HOST="$(printf '%s' "${SWITCH_HOSTS:-}" | awk '{print $1}')"
[ -n "$SWITCH_HOST" ] || { echo "SWITCH_HOSTS required" >&2; exit 1; }
# All workers for the same site MUST receive the full switch list. When each
# call receives SWITCH_HOSTS=one_host, configure ACL_EXPECTED_SWITCH_HOSTS on
# all workers, e.g. "10.7.99.31 10.7.99.32 10.7.99.33".
ACL_EXPECTED_SWITCH_HOSTS="${ACL_EXPECTED_SWITCH_HOSTS:-${SWITCH_HOSTS:-}}"
SAFE_HOST="$(echo "${SWITCH_HOST}" | tr '.:' '__')"
SWITCH_USER="${SWITCH_USER:-robert}"
SWITCH_SSH_PORT="${SWITCH_SSH_PORT:-22}"
SWITCH_KEY_PATH="${SWITCH_KEY_PATH:-$DEFAULT_KEY_PATH}"
# Host-key pinning: first contact records the switch key in the shared
# known_hosts file, later contacts must match (MITM protection). With no file
# configured (/dev/null) this degrades to the old unverified behaviour.
# Defined here because the apply-batch block below runs before the main
# SSH_OPTS are assembled.
SWITCH_SSH_KNOWN_HOSTS="${SWITCH_SSH_KNOWN_HOSTS:-/dev/null}"
SWITCH_SSH_HOSTKEY_POLICY="${SWITCH_SSH_HOSTKEY_POLICY:-accept-new}"
SSH_HOSTKEY_CHECK_OPTS="-o StrictHostKeyChecking=$SWITCH_SSH_HOSTKEY_POLICY -o UserKnownHostsFile=$SWITCH_SSH_KNOWN_HOSTS"
KEA_CONFIG_PATH="${KEA_CONFIG_PATH:-}"
PYTHON_BIN="${PYTHON_BIN:-}"

if [ -z "$KEA_CONFIG_PATH" ]; then
  if [ -f "/kea/config/dhcp4.json" ]; then
    KEA_CONFIG_PATH="/kea/config/dhcp4.json"
  else
    KEA_CONFIG_PATH="$BASE_DIR/kea/config/dhcp4.json"
  fi
fi

if [ -z "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3 2>/dev/null || true)"
fi

QUEUE_BASE="${ACL_QUEUE_DIR:-}"
if [ -z "$QUEUE_BASE" ]; then
  if [ -d "/acl-queue" ]; then
    QUEUE_BASE="/acl-queue"
  else
    QUEUE_BASE="$BASE_DIR/shared/acl-queue"
  fi
fi

LOG_FILE="${ACL_LOG_FILE:-$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.log}"
QUEUE_FILE="${ACL_QUEUE_FILE:-$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.queue}"
QUEUE_PID_FILE="${ACL_QUEUE_PID:-$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.pid}"
QUEUE_INTERVAL="${ACL_QUEUE_INTERVAL:-3}"
QUEUE_DISABLE="${ACL_QUEUE_DISABLE:-${QUEUE_DISABLE:-0}}"
if [ "$MODE" = "apply" ]; then
  QUEUE_DISABLE="1"
fi
ACL_QUEUE_DISABLE="$QUEUE_DISABLE"
QUEUE_LOCK="${ACL_QUEUE_LOCK:-$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.lock}"
LOCK_META="$QUEUE_LOCK/meta"
LOCK_STALE_SEC="${ACL_QUEUE_LOCK_STALE_SEC:-120}"
IDLE_MAX="${ACL_QUEUE_IDLE_MAX:-12}"
DEDUP_WINDOW="${ACL_DEDUP_WINDOW:-3}"
QUEUE_UMASK="${ACL_QUEUE_UMASK:-0002}"
QUEUE_GID="${ACL_QUEUE_GID:-}"
RULE_BASE="${ACL_RULE_BASE:-10000}"
case "$RULE_BASE" in
  ''|*[!0-9]*) RULE_BASE=10000 ;;
esac
if [ "$RULE_BASE" -lt 10000 ] || [ "$RULE_BASE" -gt 19999 ]; then
  RULE_BASE=10000
fi

umask "$QUEUE_UMASK" 2>/dev/null || true
mkdir -p "$QUEUE_BASE" 2>/dev/null || true
if [ -n "$QUEUE_GID" ]; then
  chgrp "$QUEUE_GID" "$QUEUE_BASE" 2>/dev/null || true
fi
chmod 2775 "$QUEUE_BASE" 2>/dev/null || true
timestamp() {
  date '+%Y-%m-%dT%H:%M:%S%z'
}
log() {
  printf '%s %s\n' "$(timestamp)" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

janitor() {
  # Hourly housekeeping: dedup stamps only matter for DEDUP_WINDOW seconds,
  # and the append-only logs would otherwise grow without bound.
  marker="$QUEUE_BASE/.janitor-last"
  now_j=$(date +%s)
  if [ -f "$marker" ]; then
    last_j=$(cat "$marker" 2>/dev/null || echo 0)
    case "$last_j" in *[!0-9]*) last_j=0 ;; esac
    [ $((now_j - last_j)) -lt 3600 ] && return 0
  fi
  echo "$now_j" > "$marker" 2>/dev/null || return 0
  find "$QUEUE_BASE" -maxdepth 1 -name '.dedup-*' -mmin +60 -delete 2>/dev/null || true
  find "$QUEUE_BASE" -maxdepth 1 -name '.acl-unblock-confirmed-*' -mtime +0 -delete 2>/dev/null || true
  for lf in "$QUEUE_BASE"/*.log; do
    [ -f "$lf" ] || continue
    sz=$(wc -c < "$lf" 2>/dev/null || echo 0)
    case "$sz" in *[!0-9]*) continue ;; esac
    if [ "$sz" -gt "${ACL_LOG_MAX_BYTES:-1048576}" ]; then
      mv -f "$lf" "$lf.1" 2>/dev/null || true
    fi
  done
}
janitor

enqueue_and_start_worker() {
  log "QUEUE action=$ACTION ip=$IP_ADDRESS host=$SWITCH_HOST"

  mkdir -p "$(dirname "$QUEUE_FILE")" 2>/dev/null || true

  (
    flock -x 9 || exit 1
    printf '%s|%s|%s\n' "$(timestamp)" "$ACTION" "$IP_ADDRESS" >> "$QUEUE_FILE"

    # PID checks are namespace-local, so kea and web each started a worker.
    # The lock file is on the shared queue volume; flock is host-wide.
    if ! flock -n 7; then
      log "QUEUE_WORKER_EXISTS action=$ACTION ip=$IP_ADDRESS"
      exit 0
    fi

    # 9>&- is essential: the worker must not inherit the enqueue flock fd,
    # or a stuck worker blocks every future enqueue on this lock.
    nohup "$SELF_SCRIPT" --worker >/dev/null 2>&1 </dev/null 7>&- 9>&- &
    echo $! > "$QUEUE_PID_FILE" 2>/dev/null || true
    log "QUEUE_WORKER_STARTED pid=$(cat "$QUEUE_PID_FILE" 2>/dev/null) interval_sec=$QUEUE_INTERVAL"
  ) 7>"$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.worker.lock" 9>"$QUEUE_FILE.lock"
}

cleanup_worker_pid() {
  if [ -f "$QUEUE_PID_FILE" ] && [ "$(cat "$QUEUE_PID_FILE" 2>/dev/null)" = "$$" ]; then
    rm -f "$QUEUE_PID_FILE" 2>/dev/null || true
  fi
}

lock_is_stale() {
  [ -f "$LOCK_META" ] || return 0

  pid=$(cut -d'|' -f1 "$LOCK_META" 2>/dev/null || echo "")
  ts=$(cut -d'|' -f2 "$LOCK_META" 2>/dev/null || echo "")
  now_lock=$(date +%s)

  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    return 1
  fi

  if [ -n "$ts" ]; then
    age=$((now_lock - ts))
    [ "$age" -ge "$LOCK_STALE_SEC" ] && return 0
  fi

  return 0
}

acquire_queue_lock() {
  if mkdir "$QUEUE_LOCK" 2>/dev/null; then
    echo "$$|$(date +%s)" > "$LOCK_META" 2>/dev/null || true
    return 0
  fi

  if lock_is_stale; then
    rm -rf "$QUEUE_LOCK" 2>/dev/null || true
    if mkdir "$QUEUE_LOCK" 2>/dev/null; then
      echo "$$|$(date +%s)" > "$LOCK_META" 2>/dev/null || true
      return 0
    fi
  fi

  return 1
}

release_queue_lock() {
  rm -rf "$QUEUE_LOCK" 2>/dev/null || true
}

process_queue_once() {
  [ -s "$QUEUE_FILE" ] || return 0

  tmp="/tmp/hp5130-acl.queue.$$"
  dedup="/tmp/hp5130-acl.dedup.$$"
  failed="/tmp/hp5130-acl.failed.$$"

  cp "$QUEUE_FILE" "$tmp"
  : > "$QUEUE_FILE"
  : > "$failed"

  # Last action per IP wins, preserving the order of each IP's final occurrence.
  # Field 4 (optional) carries the retry count for requeued failures.
  awk -F'|' '
    NF>=3 {
      action=$2; ip=$3; att=(NF>=4 ? $4 : 0)
      if (ip != "") {
        last[ip]=action
        attempts[ip]=att
        last_order[ip]=NR
      }
    }
    END {
      for (ip in last) print last_order[ip] "|" last[ip] "|" ip "|" attempts[ip]
    }
  ' "$tmp" | sort -n | awk -F'|' '{print $2 "|" $3 "|" $4}' > "$dedup"

  batch="/tmp/hp5130-acl.batch.$$"
  : > "$batch"
  while IFS='|' read -r action ip attempts; do
    [ -z "$action" ] && continue
    [ -z "$ip" ] && continue
    case "$attempts" in ''|*[!0-9]*) attempts=0 ;; esac
    printf '%s|%s|%s\n' "$action" "$ip" "$attempts" >> "$batch"
  done < "$dedup"

  if [ -s "$batch" ]; then
    count=$(wc -l < "$batch" | tr -d '[:space:]')
    log "BATCH_START count=$count host=$SWITCH_HOST"
    apply_start=$(date +%s)

    set +e
    SWITCH_HOSTS="$SWITCH_HOST" \
    SWITCH_USER="$SWITCH_USER" \
    SWITCH_SSH_PORT="$SWITCH_SSH_PORT" \
    SWITCH_KEY_PATH="$SWITCH_KEY_PATH" \
    KEA_CONFIG_PATH="$KEA_CONFIG_PATH" \
    PYTHON_BIN="$PYTHON_BIN" \
    ACL_QUEUE_DIR="$QUEUE_BASE" \
    ACL_QUEUE_FILE="$QUEUE_FILE" \
    ACL_QUEUE_PID="$QUEUE_PID_FILE" \
    ACL_LOG_FILE="$LOG_FILE" \
    ACL_QUEUE_DISABLE=1 \
    QUEUE_DISABLE=1 \
    ACL_EXPECTED_SWITCH_HOSTS="$ACL_EXPECTED_SWITCH_HOSTS" \
      "$SELF_SCRIPT" --apply-batch "$batch"
    apply_status=$?
    set -e

    apply_end=$(date +%s)
    log "BATCH_END status=$apply_status duration_sec=$((apply_end - apply_start)) count=$count"

    if [ "$apply_status" -ne 0 ]; then
      # Requeue the whole batch with incremented attempts
      while IFS='|' read -r action ip attempts; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge "${ACL_MAX_ATTEMPTS:-8}" ]; then
          log "DEFERRED action=$action ip=$ip after=$attempts attempts — requeue on next sweep"
        else
          printf '%s|%s|%s|%s\n' "$(timestamp)" "$action" "$ip" "$attempts" >> "$failed"
        fi
      done < "$batch"
    fi
    rm -f "$batch"
  fi

  if [ -s "$failed" ]; then
    cat "$failed" >> "$QUEUE_FILE"
    log "BATCH_REQUEUE_FAILED_ONLY count=$(wc -l < "$failed" | tr -d '[:space:]')"
  fi

  rm -f "$tmp" "$dedup" "$failed" 2>/dev/null || true
  return 0
}

run_worker() {
  exec 7>"$QUEUE_BASE/hp5130-acl-${SAFE_HOST}.worker.lock"
  flock -n 7 || { log "QUEUE_WORKER_EXIT reason=lock_held"; exit 0; }
  trap 'release_queue_lock; cleanup_worker_pid' EXIT INT TERM
  echo "$$" > "$QUEUE_PID_FILE" 2>/dev/null || true
  log "QUEUE_WORKER_RUNNING pid=$$ interval_sec=$QUEUE_INTERVAL"

  idle_count=0
  while true; do
    did_work=0

    if acquire_queue_lock; then
      if [ -s "$QUEUE_FILE" ]; then
        process_queue_once
        did_work=1
      fi
      release_queue_lock
    fi

    if [ "$did_work" -eq 1 ]; then
      idle_count=0
    else
      idle_count=$((idle_count + 1))
    fi

    if [ "$idle_count" -ge "$IDLE_MAX" ]; then
      log "QUEUE_WORKER_EXIT idle_cycles=$idle_count"
      exit 0
    fi

    sleep "$QUEUE_INTERVAL"
  done
}

is_valid_ip() {
  echo "$1" | awk -F. 'NF==4 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 {exit 0} {exit 1}'
}

# Print every ISP router uplink ACL number from the policy, one per line.
# Per-device deny rules go into all of them so a block holds no matter which
# uplink the traffic finally exits (PBR failover, visible_vlans, misconfig).
all_uplink_acls() {
  pol="$1"
  [ -n "$PYTHON_BIN" ] && [ -f "$pol" ] || return 0
  "$PYTHON_BIN" - "$pol" 2>/dev/null <<'PY'
import json, sys
try:
    p = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
acls = []
for r in p.get('routers', []):
    a = str(r.get('uplink_acl') or '').strip()
    if a.isdigit() and a not in acls:
        acls.append(a)
print('\n'.join(acls))
PY
}

# Return 0 if the IP falls inside any Kea BLOCKED pool CIDR (already covered by
# blanket rules at 20000+ in hp5130-acl-baseline.sh), non-zero otherwise.
ip_in_blocked_pool() {
  _ip="$1"
  [ -n "$PYTHON_BIN" ] && [ -f "$KEA_CONFIG_PATH" ] || return 1
  _res=$("$PYTHON_BIN" - "$KEA_CONFIG_PATH" "$_ip" 2>/dev/null <<'PY'
import ipaddress, json, sys
cfg, ip_str = sys.argv[1], sys.argv[2]
ip = ipaddress.ip_address(ip_str)
try:
    data = json.load(open(cfg))
except Exception:
    print('false'); sys.exit(0)
for subnet in data.get('Dhcp4', {}).get('subnet4', []):
    net = ipaddress.ip_network(subnet.get('subnet', ''), strict=False)
    if ip not in net:
        continue
    for pool in subnet.get('pools', []):
        if 'BLOCKED' in (pool.get('client-classes') or []):
            start, end = [p.strip() for p in pool['pool'].split('-')]
            for cidr in ipaddress.summarize_address_range(
                    ipaddress.ip_address(start), ipaddress.ip_address(end)):
                if ip in cidr:
                    print('true'); sys.exit(0)
    print('false'); sys.exit(0)
print('false')
PY
  )
  [ "$_res" = "true" ]
}

if [ "$MODE" = "worker" ]; then
  run_worker
  exit 0
fi

# ------------------------------------------------------------------
# Batch apply mode: process many action|ip|attempts lines in one SSH session
# ------------------------------------------------------------------
if [ "$MODE" = "apply-batch" ]; then
  if [ -z "${BATCH_FILE:-}" ] || [ ! -f "$BATCH_FILE" ]; then
    log "ERROR apply-batch missing or invalid batch file"
    exit 1
  fi

  # Collect only the items that need a real per-IP rule 
  work="/tmp/hp5130-acl.work.$$"
  # Record only commands actually included in this SSH batch.
  applied="/tmp/hp5130-acl.applied.$$"
  : > "$work"
  : > "$applied"
  while IFS='|' read -r action ip attempts; do
    [ -z "$action" ] && continue
    [ -z "$ip" ] && continue
    third=$(echo "$ip" | cut -d. -f3)
  
    printf '%s|%s\n' "$action" "$ip" >> "$work"
  done < "$BATCH_FILE"

  if [ ! -s "$work" ]; then
    log "BATCH_EMPTY_OR_ALL_SKIPPED"
    rm -f "$work" "$applied"
    exit 0
  fi

  CMDS="system-view
"
  any=0
  while IFS='|' read -r action ip; do
    VLAN_ID=""
    ACL_NUM=""
    RULE_NUM=""

    if [ -n "$PYTHON_BIN" ] && [ -f "$KEA_CONFIG_PATH" ]; then
      MAP_OUT=$("$PYTHON_BIN" - "$KEA_CONFIG_PATH" "$ip" 2>/dev/null <<'PY'
import ipaddress, json, sys
cfg, ip_str = sys.argv[1], sys.argv[2]
ip = ipaddress.ip_address(ip_str)
try:
    data = json.load(open(cfg))
except Exception:
    sys.exit(0)
for entry in data.get('Dhcp4', {}).get('subnet4', []):
    try:
        net = ipaddress.ip_network(entry.get('subnet'), strict=False)
        if ip in net:
            print(f"VLAN_ID={entry.get('id')}")
            break
    except Exception:
        continue
PY
)
      VLAN_ID=$(printf '%s\n' "$MAP_OUT" | awk -F= '/^VLAN_ID=/{print $2}')
    fi
    [ -z "$VLAN_ID" ] && VLAN_ID=$(echo "$ip" | cut -d. -f3)

    POLICY_JSON="${HP5130_POLICY_PATH:-/scripts/scriptdata/hp5130-policy.json}"
    # Every ISP uplink ACL, not just the VLAN's assigned router. Traffic can
    # leave via another uplink when PBR's NQA track is down (Comware falls
    # back to the static default) or when a VLAN has visible_vlans set, so a
    # deny on a single uplink is not a reliable block.
    ACL_NUMS=$(all_uplink_acls "$POLICY_JSON")
    [ -z "$ACL_NUMS" ] && ACL_NUMS=3953
    ACL_NUM=$(printf '%s\n' $ACL_NUMS | head -1)

    PSQL_BIN="$(command -v psql 2>/dev/null || true)"
    DB_URL="${DATABASE_URL:-}"
    if [ "$action" = "block" ] && ip_in_blocked_pool "$ip"; then
      log "SKIP_BLOCKED_POOL action=block ip=$ip reason=covered_by_blanket_range"
      continue
    fi
    if [ -n "$PSQL_BIN" ] && [ -n "$DB_URL" ]; then
      if [ "$action" = "block" ]; then
        RULE_NUM=$("$PSQL_BIN" "$DB_URL" -t -A -c "
BEGIN;
SELECT pg_advisory_xact_lock(88001);
INSERT INTO acl_rule_allocations (ip_address, rule_num)
SELECT '${ip}', COALESCE(
  (SELECT MIN(n) FROM generate_series(${RULE_BASE}, 19999) n
   WHERE n NOT IN (SELECT rule_num FROM acl_rule_allocations)), -1)
ON CONFLICT (ip_address) DO UPDATE SET allocated_at = NOW()
RETURNING rule_num;
COMMIT;" 2>/dev/null | grep -E '^[0-9]+$' | tail -1)
      else
        RULE_NUM=$("$PSQL_BIN" "$DB_URL" -t -A -c \
          "SELECT rule_num FROM acl_rule_allocations WHERE ip_address = '${ip}';" \
          2>/dev/null | grep -E '^[0-9]+$' | tail -1)
      fi
    fi

    if [ -z "$RULE_NUM" ] || [ "$RULE_NUM" = "-1" ]; then
      log "WARN batch skip action=$action ip=$ip reason=no_rule_num"
      continue
    fi

    if [ "$action" = "block" ]; then
      for acl in $ACL_NUMS; do
        CMDS="${CMDS}acl advanced ${acl}
rule ${RULE_NUM} deny ip source ${ip} 0
quit
"
      done
      log "BATCH_ADD block ip=$ip acls=$(printf '%s' "$ACL_NUMS" | tr '\n' ',') rule=$RULE_NUM"
    else
      for acl in $ACL_NUMS; do
        CMDS="${CMDS}acl advanced ${acl}
undo rule ${RULE_NUM}
quit
"
      done
      log "BATCH_ADD unblock ip=$ip acls=$(printf '%s' "$ACL_NUMS" | tr '\n' ',') rule=$RULE_NUM"
    fi
    printf '%s|%s\n' "$action" "$ip" >> "$applied"
    any=1
  done < "$work"

  if [ "$any" -eq 0 ]; then
    log "BATCH_NOTHING_TO_APPLY"
    rm -f "$work" "$applied"
    exit 0
  fi

  CMDS="${CMDS}quit

quit
"

  log "BATCH_APPLYING host=$SWITCH_HOST"
  apply_out=$(mktemp /tmp/ssh_batch.XXXXXX)
  set +e
  printf '%s\n' "$CMDS" | timeout "${ACL_SSH_TIMEOUT:-90}" ssh ${SSH_TTY_FLAG:--tt} \
    -i "$SWITCH_KEY_PATH" -p "$SWITCH_SSH_PORT" \
    -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa \
    $SSH_HOSTKEY_CHECK_OPTS \
    -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
    "${SWITCH_USER}@${SWITCH_HOST}" > "$apply_out" 2>/tmp/ssh_batch.err
  ssh_status=$?
  set -e

  if [ "$ssh_status" -eq 0 ] && ! grep -qE "% (Wrong parameter|Incomplete command|Too many parameters|Unrecognized command)|Error:" "$apply_out"; then
    log "BATCH_SUCCESS host=$SWITCH_HOST"
    if [ -n "${PSQL_BIN:-}" ] && [ -n "${DB_URL:-}" ]; then
      # A rule number is shared by ALL switches. Do not release it after the
      # first SSH success: subsequent workers still need it to undo their rules.
      # Confirm each successful host in the shared queue directory, and only
      # release the allocation when all expected hosts have confirmed.
      (
        flock -x 6 || exit 1
        while IFS='|' read -r action ip; do
          safe_ip=$(printf '%s' "$ip" | tr '.' '_')
          ack_prefix="$QUEUE_BASE/.acl-unblock-confirmed-${safe_ip}-"
          if [ "$action" = "block" ]; then
            rm -f "${ack_prefix}"* 2>/dev/null || true
            continue
          fi
          [ "$action" = "unblock" ] || continue
          printf '%s\n' "$(date +%s)" > "${ack_prefix}${SAFE_HOST}"
          all_confirmed=1
          for host in $(printf '%s' "$ACL_EXPECTED_SWITCH_HOSTS" | tr ',;' '  '); do
            safe_expected=$(printf '%s' "$host" | tr '.:' '__')
            if [ ! -f "${ack_prefix}${safe_expected}" ]; then
              all_confirmed=0
              break
            fi
          done
          if [ "$all_confirmed" -eq 1 ]; then
            if "$PSQL_BIN" "$DB_URL" -c "DELETE FROM acl_rule_allocations WHERE ip_address = '${ip}';" >/dev/null 2>&1; then
              log "UNBLOCK_CONFIRMED_ALL ip=$ip hosts=$ACL_EXPECTED_SWITCH_HOSTS"
              rm -f "${ack_prefix}"* 2>/dev/null || true
            else
              log "ERROR acl allocation cleanup failed ip=$ip"
            fi
          else
            log "UNBLOCK_CONFIRMED_HOST ip=$ip host=$SWITCH_HOST awaiting=$ACL_EXPECTED_SWITCH_HOSTS"
          fi
        done < "$applied"
      ) 6>"$QUEUE_BASE/.acl-unblock-confirmations.lock"
    fi
    rm -f "$apply_out" /tmp/ssh_batch.err "$work" "$applied"
    exit 0
  else
    log "BATCH_FAILED status=$ssh_status"
    log "       stdout: $(cat "$apply_out" 2>/dev/null)"
    log "       stderr: $(cat /tmp/ssh_batch.err 2>/dev/null)"
    rm -f "$apply_out" /tmp/ssh_batch.err "$work" "$applied"
    exit 1
  fi
fi


if [ "$MODE" != "apply-batch" ] && ! is_valid_ip "$IP_ADDRESS"; then
  log "SKIP_INVALID action=$ACTION ip=$IP_ADDRESS"
  exit 0
fi



# ------------------------------------------------------------------
# Deduplication with detailed debug logging
# ------------------------------------------------------------------
SAFE_IP="$(echo "$IP_ADDRESS" | tr '.' '_')"
# A fresh block invalidates any confirmations from the prior unblock cycle.
if [ "$ACTION" = "block" ] && [ "$QUEUE_DISABLE" != "1" ]; then
  (
    flock -x 6 || exit 1
    rm -f "$QUEUE_BASE/.acl-unblock-confirmed-${SAFE_IP}-"* 2>/dev/null || true
  ) 6>"$QUEUE_BASE/.acl-unblock-confirmations.lock"
fi
DEDUP_FILE="$QUEUE_BASE/.dedup-${ACTION}-${SAFE_IP}-${SAFE_HOST}"
now=$(date +%s)

log "DEDUP: === START ==="
log "DEDUP: ACTION=$ACTION IP=$IP_ADDRESS"
log "DEDUP: now=$now (from date +%s)"
log "DEDUP: DEDUP_FILE=$DEDUP_FILE"
log "DEDUP: DEDUP_WINDOW=$DEDUP_WINDOW"
log "DEDUP: ACL_QUEUE_DISABLE=$QUEUE_DISABLE"

if [ "$QUEUE_DISABLE" != "1" ]; then
  DEDUP_RC=0

  set +e
  (
    flock -x 8 || exit 2

    if [ -f "$DEDUP_FILE" ]; then
      raw_content=$(cat "$DEDUP_FILE" 2>/dev/null)
      log "DEDUP: raw file content = '$raw_content'"

      last=$(printf '%s' "$raw_content" | tr -d '[:space:]')
      log "DEDUP: last (after cleanup) = '$last'"

      if [ -n "$last" ] && [ "$last" -eq "$last" ] 2>/dev/null; then
        age=$((now - last))
        log "DEDUP: calculated age = $age seconds"

        if [ "$age" -lt "$DEDUP_WINDOW" ]; then
          log "SKIP_DUP action=$ACTION ip=$IP_ADDRESS age_sec=$age within_window=$DEDUP_WINDOW"
          log "DEDUP: === SKIP ==="
          exit 100
        fi

        log "DEDUP: age ($age) >= DEDUP_WINDOW ($DEDUP_WINDOW) - proceeding"
      else
        log "DEDUP: WARNING - could not parse last as integer. last='$last'"
      fi
    else
      log "DEDUP: file does not exist - will create new one"
    fi

    printf '%s\n' "$now" > "$DEDUP_FILE" 2>/dev/null || exit 3
    log "DEDUP: wrote new timestamp $now to dedup file"
    exit 0
  ) 8>"$DEDUP_FILE.lock"
  DEDUP_RC=$?
  set -e

  case "$DEDUP_RC" in
    0)
      log "DEDUP: === END ==="
      enqueue_and_start_worker
      exit 0
      ;;
    100)
      log "DEDUP: === END ==="
      exit 0
      ;;
    *)
      log "DEDUP: ERROR rc=$DEDUP_RC action=$ACTION ip=$IP_ADDRESS"
      log "DEDUP: === END ==="
      exit 1
      ;;
  esac
else
  log "DEDUP: ACL_QUEUE_DISABLE=1 - authoritative execution, skipping dedup and queue"
  log "DEDUP: === END ==="
fi

# ------------------------------------------------------------------
# Resolve VLAN ID and host offset using Kea config (with debug)
# ------------------------------------------------------------------
MAP_OUT=""
VLAN_ID=""
HOST_OFFSET=""

log "VLAN_RESOLVE: Starting VLAN lookup for IP=$IP_ADDRESS"
log "VLAN_RESOLVE: PYTHON_BIN=${PYTHON_BIN:-<empty>}"
log "VLAN_RESOLVE: KEA_CONFIG_PATH=${KEA_CONFIG_PATH:-<empty>}"

if [ -n "$PYTHON_BIN" ] && [ -f "$KEA_CONFIG_PATH" ]; then
    log "VLAN_RESOLVE: [BRANCH] Python available and Kea config exists → running Python lookup"

    MAP_OUT=$(
      "$PYTHON_BIN" - "$KEA_CONFIG_PATH" "$IP_ADDRESS" 2>&1 <<'PY'
import ipaddress
import json
import sys

config_path = sys.argv[1]
ip_str = sys.argv[2]

try:
    with open(config_path, 'r', encoding='utf-8') as handle:
        data = json.load(handle)
except Exception as e:
    print(f"ERROR=failed_to_read_kea_config:{e}")
    sys.exit(1)

ip = ipaddress.ip_address(ip_str)
found = False

for entry in data.get('Dhcp4', {}).get('subnet4', []):
    try:
        vlan_id = int(entry.get('id'))
    except Exception:
        continue

    try:
        network = ipaddress.ip_network(entry.get('subnet'), strict=False)
    except Exception:
        continue

    if ip in network:
        offset = int(ip) - int(network.network_address)
        print(f"VLAN_ID={vlan_id}")
        print(f"OFFSET={offset}")
        found = True
        break

if not found:
    print("ERROR=no_matching_subnet_found")
PY
)

    log "VLAN_RESOLVE: Python output = '$MAP_OUT'"

    # Parse the output
    VLAN_ID="$(printf '%s\n' "$MAP_OUT" | awk -F= '/^VLAN_ID=/{print $2}')"
    HOST_OFFSET="$(printf '%s\n' "$MAP_OUT" | awk -F= '/^OFFSET=/{print $2}')"

    if [ -n "$VLAN_ID" ] && [ -n "$HOST_OFFSET" ]; then
        log "VLAN_RESOLVE: [SUCCESS] VLAN_ID=$VLAN_ID HOST_OFFSET=$HOST_OFFSET"
    else
        log "VLAN_RESOLVE: [WARNING] Could not parse VLAN_ID or HOST_OFFSET from Python output"
    fi

else
    log "VLAN_RESOLVE: [ELSE] Python not available or Kea config missing"
    log "VLAN_RESOLVE: Falling back to parsing IP address manually"

    # Fallback parsing from IP address
    VLAN_ID="$(echo "$IP_ADDRESS" | awk -F. '{print $3}')"
    HOST_OFFSET="$(echo "$IP_ADDRESS" | awk -F. '{print $4}')"

    if [ -n "$VLAN_ID" ] && [ -n "$HOST_OFFSET" ]; then
        log "VLAN_RESOLVE: [FALLBACK SUCCESS] VLAN_ID=$VLAN_ID HOST_OFFSET=$HOST_OFFSET (parsed from IP)"
    else
        log "VLAN_RESOLVE: [FALLBACK FAILED] Could not parse VLAN_ID/HOST_OFFSET from IP=$IP_ADDRESS"
    fi
fi

# Final validation
if [ -z "$VLAN_ID" ] || [ -z "$HOST_OFFSET" ]; then
    log "SKIP_INVALID action=$ACTION ip=$IP_ADDRESS reason=unknown_vlan_or_offset"
    exit 0
fi


# ------------------------------------------------------------------
# Determine correct router uplink ACL from hp5130-policy.json
# ------------------------------------------------------------------
log "ACL_LOOKUP: Starting ACL lookup for VLAN_ID=$VLAN_ID"

POLICY_JSON="${HP5130_POLICY_PATH:-/scripts/scriptdata/hp5130-policy.json}"
ACL_NUM=""

log "ACL_LOOKUP: POLICY_JSON=$POLICY_JSON"
log "ACL_LOOKUP: PYTHON_BIN=${PYTHON_BIN:-<empty>}"

if [ -n "$PYTHON_BIN" ] && [ -f "$POLICY_JSON" ] && [ -n "$VLAN_ID" ]; then
    log "ACL_LOOKUP: [BRANCH] Entering Python lookup path"

    # All ISP uplink ACLs (see all_uplink_acls). ACL_NUM keeps the VLAN's own
    # router ACL first for logging; ACL_NUMS is what the rules are written to.
    ACL_NUMS=$(all_uplink_acls "$POLICY_JSON")
    ACL_NUM=$(
        "$PYTHON_BIN" - "$POLICY_JSON" "$VLAN_ID" 2>&1 <<'PY'
import json
import sys

policy_path = sys.argv[1]
target_vlan = int(sys.argv[2])

with open(policy_path, 'r', encoding='utf-8') as f:
    policy = json.load(f)

# Step 1: Find the VLAN entry
vlan_entry = None
for v in policy.get('vlans', []):
    if int(v.get('vlan_id', 0)) == target_vlan:
        vlan_entry = v
        break

if not vlan_entry:
    print("ERROR=no_vlan_entry")
    sys.exit(0)

# Step 2: Get isp_router_id (with fallback)
isp_router_id = vlan_entry.get('isp_router_id')
if isp_router_id is None:
    isp_router_id = vlan_entry.get('resolved_isp_router_id') or 1

isp_router_id = int(isp_router_id)
print(f"DEBUG_ISP_ROUTER_ID={isp_router_id}")

# Step 3: Find router and return uplink_acl
for router in policy.get('routers', []):
    if int(router.get('id', 0)) == isp_router_id:
        acl = router.get('uplink_acl')
        if acl:
            print(acl)
            sys.exit(0)

print("ERROR=no_matching_router")
PY
    )

    log "ACL_LOOKUP: Python output = '$ACL_NUM'"

    # Clean up in case Python printed debug lines
    ACL_NUM=$(printf '%s\n' "$ACL_NUM" | grep -v '^DEBUG_' | tail -1 | tr -d '[:space:]')

    if [ -n "$ACL_NUM" ] && [ "$ACL_NUM" -eq "$ACL_NUM" ] 2>/dev/null; then
        log "ACL_LOOKUP: [SUCCESS] ACL_NUM=$ACL_NUM for VLAN_ID=$VLAN_ID"
    else
        log "ACL_LOOKUP: [WARNING] Invalid or empty ACL_NUM returned"
        ACL_NUM=""
    fi

else
    log "ACL_LOOKUP: [ELSE] Python, policy file, or VLAN_ID missing"
    ACL_NUM=""
fi

if [ -z "$ACL_NUM" ]; then
    log "ERROR: Could not determine uplink_acl for VLAN $VLAN_ID from policy"
    ACL_NUM=""
fi
[ -z "${ACL_NUMS:-}" ] && ACL_NUMS="$ACL_NUM"
log "ACL_LOOKUP: uplink ACLs to update: $(printf '%s' "$ACL_NUMS" | tr '\n' ' ')"





if [ -z "$VLAN_ID" ] || [ -z "$HOST_OFFSET" ]; then
  VLAN_ID="$(echo "$IP_ADDRESS" | awk -F. '{print $3}')"
  HOST_OFFSET="$(echo "$IP_ADDRESS" | awk -F. '{print $4}')"
fi

if [ -z "$VLAN_ID" ] || [ -z "$HOST_OFFSET" ]; then
  log "SKIP_INVALID action=$ACTION ip=$IP_ADDRESS reason=unknown_vlan"
  exit 0
fi

# Safety: never allocate or add a per-IP rule for an IP already covered by a
# blanket blocked-pool range rule (20000+ in hp5130-acl-baseline.sh). Check
# BEFORE inserting into acl_rule_allocations so no DB row is leaked.
if [ "$ACTION" = "block" ] && ip_in_blocked_pool "$IP_ADDRESS"; then
  log "SKIP_BLOCKED_POOL action=$ACTION ip=$IP_ADDRESS reason=covered_by_blanket_range"
  exit 0
fi

# ---------------------------------------------------------------------------
# Rule number allocation
# Prefer a database-backed allocation (unique per IP, reuses freed numbers,
# guaranteed to stay in RULE_BASE..19999).
# ---------------------------------------------------------------------------
RULE_NUM=""
PSQL_BIN="$(command -v psql 2>/dev/null || true)"
DB_URL="${DATABASE_URL:-}"

if [ -n "$PSQL_BIN" ] && [ -n "$DB_URL" ]; then
  if [ "$ACTION" = "block" ]; then
    # Allocate lowest available rule number (RULE_BASE–19999) for this IP, or
    # return the existing one if the IP is already in the table.
    # Starting at RULE_BASE (default 10000) ensures dynamic per-IP deny rules
    # never collide with static baseline rules (portal permit at rule 5,
    # VLAN deny rules at 10–50, DoH/DoT rules at lower hundreds).
    _psql_out=$(
      "$PSQL_BIN" "$DB_URL" -t -A 2>/dev/null << EOSQL
BEGIN;
SELECT pg_advisory_xact_lock(88001);
INSERT INTO acl_rule_allocations (ip_address, rule_num)
SELECT '${IP_ADDRESS}', COALESCE(
    (SELECT MIN(n) FROM generate_series(${RULE_BASE}, 19999) n
     WHERE n NOT IN (SELECT rule_num FROM acl_rule_allocations)),
    -1
)
ON CONFLICT (ip_address) DO UPDATE
    SET allocated_at = NOW()
RETURNING rule_num;
COMMIT;
EOSQL
    )
    RULE_NUM=$(printf '%s\n' "$_psql_out" | grep -E '^[0-9]+$' | tail -1)
    if [ -z "$RULE_NUM" ] || [ "$RULE_NUM" = "-1" ]; then
      log "WARN action=$ACTION ip=$IP_ADDRESS reason=rule_alloc_failed fallback=formula"
      RULE_NUM=""
    fi
  else
    # Look up the previously allocated rule number for this IP.
    RULE_NUM=$(
      "$PSQL_BIN" "$DB_URL" -t -A \
        -c "SELECT rule_num FROM acl_rule_allocations WHERE ip_address = '${IP_ADDRESS}';" \
        2>/dev/null | grep -E '^[0-9]+$' | tail -1
    )
    if [ -z "$RULE_NUM" ]; then
      # No per-IP rule was ever allocated for this IP.
      # For unblock this is normal (device was only covered by a range/pool ACL
      # or never explicitly blocked). Treat as success — nothing to undo.
      log "SUCCESS action=$ACTION ip=$IP_ADDRESS reason=no_rule_alloc_found nothing_to_undo"
      exit 0
    fi
  fi
fi

if [ -z "$RULE_NUM" ]; then
  # Only reachable for block (or when psql/DATABASE_URL is unavailable).
  # Keep the hard failure for block so we never silently skip a deny rule.
  log "ERROR action=$ACTION ip=$IP_ADDRESS reason=no_rule_allocation"
  exit 1
fi

SSH_TTY_FLAG="${SSH_TTY_FLAG:--tt}"  # Changed: Default to -tt for Comware
SSH_TTY_FALLBACK="${SSH_TTY_FALLBACK:-0}"  # Changed: Disable fallback
SSH_HOSTKEY_OPTS="${SSH_HOSTKEY_OPTS:--o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa}"
SSH_OPTS="-i $SWITCH_KEY_PATH -p $SWITCH_SSH_PORT $SSH_HOSTKEY_OPTS $SSH_HOSTKEY_CHECK_OPTS -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3"
# Hard cap per SSH session. Without it, a session left at the switch prompt
# hangs until the vty idle-timeout (15 min) and wedges the whole queue.
SSH_TIMEOUT="${ACL_SSH_TIMEOUT:-90}"

run_ssh() {
  phase="$1"
  cmds="$2"
  tty_flag="$SSH_TTY_FLAG"
  temp_out=$(mktemp /tmp/ssh_out.XXXXXX)
  temp_err=$(mktemp /tmp/ssh_err.XXXXXX)

  set +e
  printf "%s\n" "$cmds" | timeout "$SSH_TIMEOUT" ssh $tty_flag $SSH_OPTS "${SWITCH_USER}@${SWITCH_HOST}" > "$temp_out" 2> "$temp_err"
  status=$?
  set -e

  if [ $status -eq 124 ]; then
    log "ERROR action=$ACTION phase=$phase status=timeout after ${SSH_TIMEOUT}s"
  fi
  if [ $status -ne 0 ]; then
    log "ERROR action=$ACTION phase=$phase status=$status"
    log "       stdout: $(cat "$temp_out")"
    log "       stderr: $(cat "$temp_err")"
  else
    log "SUCCESS action=$ACTION phase=$phase"
    # Only log stdout if it's non-empty (to avoid noise)
    if [ -s "$temp_out" ]; then
        log "       stdout: $(cat "$temp_out")"
    fi
  fi
  rm -f "$temp_out" "$temp_err"

  return $status
}

# A piped SSH session on this switch echoes the commands it accepted.
# Without a per-operation "save force", success is: SSH exit 0 and no
# Comware error lines in the capture.
apply_accepted() {
  # $1 is the capture file. Grep the file, not the path string.
  f="$1"
  if grep -qE "% (Wrong parameter|Incomplete command|Too many parameters|Unrecognized command)|Error:" "$f"; then
    log "ERROR action=$ACTION reason=switch_error_in_output file=$f"
    return 1
  fi
  return 0
}

log "APPLY action=$ACTION ip=$IP_ADDRESS vlan=$VLAN_ID acl=${ACL_NUM} rule=$RULE_NUM host=$SWITCH_HOST"

if [ "$ACTION" = "block" ]; then
  CMDS="system-view
"
  for acl in $ACL_NUMS; do
    CMDS="${CMDS}acl advanced ${acl}
rule $RULE_NUM deny ip source $IP_ADDRESS 0
quit
"
  done
  CMDS="${CMDS}quit

quit
"
elif [ "$ACTION" = "unblock" ]; then
  # One system-view session, every uplink ACL. The policy ACL also loses the
  # allocated id and the old formula id even when display did not list them.
  CMDS="system-view
"
  seen=" "
  add_undo() {
    acl="$1"; n="$2"
    case "$n" in ''|*[!0-9]*) return 0 ;; esac
    case "$seen" in *" $acl:$n "*) return 0 ;; esac
    seen="$seen$acl:$n "
    CMDS="${CMDS}acl advanced ${acl}
undo rule ${n}
quit
"
    log "UNBLOCK_UNDO ip=$IP_ADDRESS acl=$acl rule=$n"
  }
  for acl in $ACL_NUMS; do
    add_undo "$acl" "$RULE_NUM"
  done
  CMDS="${CMDS}quit

quit
"
else
  echo "Invalid action: $ACTION" >&2
  exit 1
fi


# ------------------------------------------------------------------
# DEBUG: Show exactly what we are about to send to the switch
# ------------------------------------------------------------------
log "DEBUG: Final ACL_NUM resolved = ${ACL_NUM:-<NONE>}"
log "DEBUG: Commands being sent for action=$ACTION ip=$IP_ADDRESS:"

# Log each line of the command block
printf '%s\n' "$CMDS" | while IFS= read -r line || [ -n "$line" ]; do
    log "    $line"
done


if [ "$QUEUE_DISABLE" = "1" ]; then
  # Execute commands via SSH (force TTY for Comware)
  apply_start=$(date +%s)
  log "START action=$ACTION phase=apply_save ip=$IP_ADDRESS vlan=$VLAN_ID acl=${ACL_NUM} rule=$RULE_NUM host=$SWITCH_HOST"
  apply_out=$(mktemp /tmp/ssh_apply.XXXXXX)
  set +e
  printf "%s\n" "$CMDS" | timeout "$SSH_TIMEOUT" ssh $SSH_TTY_FLAG $SSH_OPTS "${SWITCH_USER}@${SWITCH_HOST}" > "$apply_out" 2>/tmp/ssh_apply.err
  ssh_status=$?
  set -e
  apply_end=$(date +%s)
  apply_duration=$((apply_end - apply_start))
  if [ "$ssh_status" -eq 0 ] && ! apply_accepted "$apply_out"; then
    log "ERROR action=$ACTION phase=apply_save ip=$IP_ADDRESS reason=switch_rejected_commands"
    ssh_status=1
  fi
  if [ "$ssh_status" -ne 0 ]; then
    log "ERROR action=$ACTION phase=apply_save status=$ssh_status"
    log "       stdout: $(cat "$apply_out")"
    log "       stderr: $(cat /tmp/ssh_apply.err 2>/dev/null)"
  else
    log "SUCCESS action=$ACTION phase=apply_save ip=$IP_ADDRESS acl=$ACL_NUM rule=$RULE_NUM"
  fi
  rm -f "$apply_out" /tmp/ssh_apply.err
  log "END action=$ACTION phase=apply_save ip=$IP_ADDRESS status=$ssh_status duration_sec=$apply_duration"

  if [ "$ACTION" = "unblock" ] && [ "$ssh_status" = "0" ] \
     && [ -n "${PSQL_BIN:-}" ] && [ -n "${DB_URL:-}" ]; then
    "$PSQL_BIN" "$DB_URL" -c \
      "DELETE FROM acl_rule_allocations WHERE ip_address = '${IP_ADDRESS}';" \
      2>/dev/null || true
    log "ALLOC_RELEASED ip=$IP_ADDRESS"
  fi

  exit $ssh_status
fi


# Normal invocations should have exited immediately after enqueueing; reaching
# this point without --apply means queue mode was disabled incorrectly.
log "ERROR action=$ACTION ip=$IP_ADDRESS reason=reached_apply_path_without_queue_disable"
exit 1
