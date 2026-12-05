#!/bin/sh
# Wrapper entrypoint for the syslog-ng container that adds size-based log
# rotation for /var/log/remote-syslog.log while keeping syslog-ng as PID 1.
#
# Environment variables:
#   SYSLOG_LOG_FILE               Path to rotate (default: /var/log/remote-syslog.log)
#   SYSLOG_LOG_MAX_BYTES          Rotate when file exceeds this size in bytes (default: 52428800 = 50 MiB)
#   SYSLOG_LOG_KEEP               Number of compressed archives to keep (default: 7)
#   SYSLOG_ROTATE_CHECK_INTERVAL  Seconds between size checks (default: 600)
set -eu

SYSLOG_LOG_FILE="${SYSLOG_LOG_FILE:-/var/log/remote-syslog.log}"
SYSLOG_LOG_MAX_BYTES="${SYSLOG_LOG_MAX_BYTES:-52428800}"
SYSLOG_LOG_KEEP="${SYSLOG_LOG_KEEP:-7}"
SYSLOG_ROTATE_CHECK_INTERVAL="${SYSLOG_ROTATE_CHECK_INTERVAL:-600}"
SYSLOG_REOPEN_CMD="${SYSLOG_REOPEN_CMD:-/usr/sbin/syslog-ng-ctl reopen}"

rotate_syslog_log() {
  [ -f "$SYSLOG_LOG_FILE" ] || return 0

  sz=$(wc -c < "$SYSLOG_LOG_FILE" 2>/dev/null || echo 0)
  sz=$(printf '%s' "$sz" | tr -d '[:space:]')
  case "$sz" in
    ''|*[!0-9]*) return 0 ;;
  esac

  [ "$sz" -gt "$SYSLOG_LOG_MAX_BYTES" ] || return 0

  keep="$SYSLOG_LOG_KEEP"
  case "$keep" in
    ''|*[!0-9]*) keep=7 ;;
  esac

  if [ "$keep" -gt 0 ]; then
    i="$keep"
    while [ "$i" -ge 2 ]; do
      prev=$((i - 1))
      if [ -f "${SYSLOG_LOG_FILE}.${prev}.gz" ]; then
        mv -f "${SYSLOG_LOG_FILE}.${prev}.gz" "${SYSLOG_LOG_FILE}.${i}.gz" 2>/dev/null || true
      fi
      i="$prev"
    done
    mv -f "$SYSLOG_LOG_FILE" "${SYSLOG_LOG_FILE}.1"
  else
    rm -f "$SYSLOG_LOG_FILE"
  fi

  # Pre-create the active log file immediately so watchdog and nat-parser
  # never observe a missing file during the brief window before syslog-ng reopens.
  : > "$SYSLOG_LOG_FILE"
  chmod 0644 "$SYSLOG_LOG_FILE" 2>/dev/null || true

  # Ask syslog-ng to close the rotated inode and open the new file.
  if ! $SYSLOG_REOPEN_CMD >/dev/null 2>&1; then
    echo "syslog-rotate: warning: '$SYSLOG_REOPEN_CMD' failed" >&2
  fi

  if [ "$keep" -gt 0 ] && [ -f "${SYSLOG_LOG_FILE}.1" ]; then
    sleep 1
    gzip -f "${SYSLOG_LOG_FILE}.1" 2>/dev/null || true
  fi

  echo "syslog-rotate: rotated $SYSLOG_LOG_FILE (was ${sz} bytes, keeping ${keep} archives)" >&2
}

if [ "${1:-}" = "--rotate-once" ]; then
  rotate_syslog_log
  exit 0
fi

# Background rotation loop. Waits briefly for syslog-ng to start its control
# socket before the first check, then checks periodically.
(
  sleep 10
  while true; do
    rotate_syslog_log || true
    sleep "$SYSLOG_ROTATE_CHECK_INTERVAL"
  done
) &

exec /usr/local/bin/entrypoint.sh "$@"
