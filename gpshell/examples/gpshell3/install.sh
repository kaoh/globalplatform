#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    source "$SCRIPT_DIR/example-card.sh"
    prepare_card "$@"
fi
CAP_FILE="${CAP_FILE:-${SCRIPT_DIR}/helloworld.cap}"
LOAD_FILE_AID="${LOAD_FILE_AID:-D0D1D2D3D4D501}"
APPLET_AID="${APPLET_AID:-D0D1D2D3D4D50101}"

if [[ ! -f "$CAP_FILE" ]]; then
    echo "Missing CAP file: $CAP_FILE"
    exit 1
fi

begin_example
echo "Running install/get-status/delete flow with ${GPSHELL3_BIN}"

# test_install
card install "$CAP_FILE"

# test_get_status
card list-apps

check_installed install

# test_delete
card delete "$APPLET_AID"
card delete "$LOAD_FILE_AID"

end_example
echo "Install/get-status/delete flow completed."
