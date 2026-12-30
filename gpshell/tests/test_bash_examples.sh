#!/usr/bin/env bash
# A reserved applet must stop the suite before its first write.
set -euo pipefail
suite="$(cd "$(dirname "$0")/../examples/gpshell3" && pwd)/run-examples.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GPSHELL3_BIN="$work/gpshell3" CALLS="$work/calls"
cat > "$GPSHELL3_BIN" <<'STUB'
#!/bin/sh
case " $* " in
    *" inspect-card "*) data='{"cardPresent":true,"reader":"contact","selectedIsd":"A000000151000000","cplc":{"icSerialNumber":"12345678"}}' ;;
    *" list-apps "*) data='{"applications":[{"aid":"D0D1D2D3D4D50101"}],"loadFiles":[{"aid":"factory"}],"securityDomains":[{"aid":"ISD"}]}' ;;
    *" list-keys "*) data='{"keys":[{"keySetVersion":1}]}' ;;
    *) echo unexpected >> "$CALLS"; exit 99 ;;
esac
printf '{"ok":true,"result":%s}\n' "$data"
STUB
chmod +x "$GPSHELL3_BIN"
if bash "$suite" > "$work/output" 2>&1 <<'INPUT'
J3R452
yes
RUN
INPUT
then
    echo "Expected collision to stop the suite" >&2
    exit 1
fi
grep -Fq 'already in use' "$work/output"
test ! -e "$CALLS"
