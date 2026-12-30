#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    source "$SCRIPT_DIR/example-card.sh"
    prepare_card "$@"
fi
CAP_FILE="${CAP_FILE:-${SCRIPT_DIR}/helloworld.cap}"
FIXTURE_DIR="$SCRIPT_DIR"
if [[ ! -f "$FIXTURE_DIR/ecc_public_key_test.pem" ]]; then
    FIXTURE_DIR="$SCRIPT_DIR/../../../globalplatform/src"
fi
ECC_PUBLIC_KEY="${ECC_PUBLIC_KEY:-${FIXTURE_DIR}/ecc_public_key_test.pem}"
ECC_PRIVATE_KEY="${ECC_PRIVATE_KEY:-${FIXTURE_DIR}/ecc_private_key_test.pem}"

SD_AID="D4D4D4D4D4010101"
SD_PKG_AID="A0000001515350"
SD_MODULE_AID="A000000151535041"
LOAD_FILE_AID="D0D1D2D3D4D501"
APPLET_AID="D0D1D2D3D4D50101"
SD_KEY="404142434445464748494A4B4C4D4E40"

for required_file in "$CAP_FILE" "$ECC_PUBLIC_KEY" "$ECC_PRIVATE_KEY"; do
    if [[ ! -f "$required_file" ]]; then
        echo "Missing required file: $required_file"
        exit 1
    fi
done

begin_example
echo "Running DAP ECC flow with ${GPSHELL3_BIN}"

# test_dap_install_sd_with_mandated_dap
card install-sd \
    --load-file "$SD_PKG_AID" \
    --module "$SD_MODULE_AID" \
    --priv dap-verif,mandated-dap \
    --extradition-here isd \
    --delete-here isd \
    --extradition-away isd \
    "$SD_AID"

# test_dap_personalize_sd
card --sd "$SD_AID" --scp 3 --sec mac \
    put-auth --kv 0 --new-kv 1 --type aes --key "$SD_KEY"
card --sd "$SD_AID" --kv 1 --key "$SD_KEY" \
    put-dap-key --kv 0 --new-kv 0x73 --key-type ecc "$ECC_PUBLIC_KEY"

# test_dap_calculate_helloworld_ecc_dap
HASH="$("$GPSHELL3_BIN" hash --sha256 "$CAP_FILE" | tr -d '\r\n')"
DAP_SIG="$("$GPSHELL3_BIN" sign-dap ecc "$HASH" "$ECC_PRIVATE_KEY" | tr -d '\r\n')"

# test_install_helloworld_with_dap
card install --load-only \
    --hash "$HASH" \
    --dap "$DAP_SIG" \
    --dap-sd "$SD_AID" \
    "$CAP_FILE"

card install --install-only --load-file "$LOAD_FILE_AID" --module "$APPLET_AID" --applet "$APPLET_AID"

check_installed dap

# test_dap_delete_key
card --sd "$SD_AID" --kv 1 --key "$SD_KEY" del-key --kv 0x73

# test_dap_delete_helloworld
card delete "$APPLET_AID"
card delete "$LOAD_FILE_AID"

# test_dap_delete_sd
card delete "$SD_AID"

end_example
echo "DAP ECC flow completed."
