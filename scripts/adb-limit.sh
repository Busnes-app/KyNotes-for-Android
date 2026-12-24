# shellcheck shell=bash
# Source this. A frozen emulator never answers, and a call without a time limit then waits until the
# job's own timeout. A call that is cut off says so and ends with 124 (137 if it had to be killed).

# Usage: with_limit <seconds> <command> [argument...]
with_limit() {
  local limit=$1 status=0
  shift
  # macOS may have no timeout; it is only needed in CI.
  command -v timeout > /dev/null 2>&1 || { "$@"; return; }
  timeout -k 5 "$limit" "$@" || status=$?
  case $status in 124 | 137) echo "No answer within $limit s: $*" >&2 ;; esac
  return "$status"
}

# ADB_LIMIT: seconds, for calls that need more or less. ADB: the adb to use if not the one in PATH.
adb() { with_limit "${ADB_LIMIT:-60}" "${ADB:-$(type -P adb)}" "$@"; }

# For `trap stop_frozen_emulator EXIT`. In CI the emulator action ends with `adb emu kill`, which
# waits forever for a frozen emulator.
stop_frozen_emulator() {
  if [ $? -ne 0 ] && [ "${GITHUB_ACTIONS:-}" = true ] \
    && [ "$(adb shell getprop sys.boot_completed </dev/null 2>/dev/null | tr -d '\r')" != 1 ]; then
    echo "The emulator no longer answers; stopping it." >&2
    pkill -9 -f qemu-system || true
  fi
}
