#!/usr/bin/env bash
# VERITRACE P10 candidate: clean-checkout toolchain verification (read-only).
#
# Usage:  bash bootstrap_check.sh [--repo <clone>] [--json <out.json>]
# Reports tool presence and versions against the documented floors. It installs
# nothing, starts nothing and contacts no network. Exit 1 if a REQUIRED tool is
# missing or below its floor; OPTIONAL tools only produce WARN.
set -euo pipefail

REPO="."
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --json) OUT="$2"; shift 2 ;;
    *) echo "usage: $0 [--repo DIR] [--json FILE]" >&2; exit 64 ;;
  esac
done

rows=()
fail=0

ver_ge() { # ver_ge HAVE WANT -> 0 when HAVE >= WANT (dotted numeric)
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]
}

check() { # check NAME LEVEL FLOOR COMMAND... ; the command must print a version
  local name="$1" level="$2" floor="$3"; shift 3
  local v status
  if v="$("$@" 2>/dev/null | grep -Eo '[0-9]+(\.[0-9]+)+' | head -1)" && [ -n "$v" ]; then
    if [ -z "$floor" ] || ver_ge "$v" "$floor"; then status=PASS; else status=FAIL; fi
  else
    v=""; status=FAIL
  fi
  if [ "$status" = FAIL ] && [ "$level" = OPTIONAL ]; then status=WARN; fi
  [ "$status" = FAIL ] && fail=1
  rows+=("{\"tool\":\"$name\",\"level\":\"$level\",\"floor\":\"$floor\",\"observed\":\"$v\",\"status\":\"$status\"}")
}

# Floors come from the declared projects: pyproject requires-python >=3.12 (all prototypes),
# product README "PostgreSQL 16, Python 3.12+", lab runbooks for Docker and .NET 8.
check git        REQUIRED "2.30" git --version
check python3    REQUIRED "3.12" python3 --version
check pytest     OPTIONAL "9.0"  python3 -m pytest --version
check node       OPTIONAL "20.0" node --version
check npm        OPTIONAL "10.0" npm --version
check postgresql OPTIONAL "16.0" /usr/lib/postgresql/16/bin/postgres --version
check docker     OPTIONAL ""     docker --version
check dotnet     OPTIONAL "8.0"  dotnet --version

head=""; clean="unknown"
if git -C "$REPO" rev-parse HEAD >/dev/null 2>&1; then
  head="$(git -C "$REPO" rev-parse HEAD)"
  if [ -z "$(git -C "$REPO" status --porcelain --untracked-files=all)" ]; then clean=true; else clean=false; fi
fi

json="{\"record\":\"P10_BOOTSTRAP_TOOLCHAIN_CHECK\",\"head\":\"$head\",\"cleanTree\":\"$clean\",\"tools\":[$(IFS=,; echo "${rows[*]}")]}"
if [ -n "$OUT" ]; then printf '%s\n' "$json" > "$OUT"; fi
printf '%s\n' "$json"
exit $fail
