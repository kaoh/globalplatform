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
RECEIPT_KEY="101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F"

for required_file in "$CAP_FILE" "$ECC_PUBLIC_KEY" "$ECC_PRIVATE_KEY"; do
    if [[ ! -f "$required_file" ]]; then
        echo "Missing required file: $required_file"
        exit 1
    fi
done

begin_example
echo "Running delegated-management ECC flow with ${GPSHELL3_BIN}"

# test_dm_put_token_key_ecc
card put-dm-token --kv 0 --new-kv 0x70 --token-type ecc "$ECC_PUBLIC_KEY"

# test_dm_put_receipt_key_aes256
card put-dm-receipt --kv 0 --new-kv 0x71 --receipt-type aes "$RECEIPT_KEY"

# test_dm_install_sd_with_delegated_management
card install-sd \
    --load-file "$SD_PKG_AID" \
    --module "$SD_MODULE_AID" \
    --priv delegated-mgmt \
    --extradition-here isd \
    --delete-here isd \
    --extradition-away isd \
    "$SD_AID"

# test_personalize_sd
card --sd "$SD_AID" --scp 3 --sec mac \
    put-auth --kv 0 --new-kv 1 --type aes --key "$SD_KEY"

# test_dm_calculate_load_token_ecc
HASH="$("$GPSHELL3_BIN" hash --sha256 "$CAP_FILE" | tr -d '\r\n')"
LOAD_TOKEN="$("$GPSHELL3_BIN" sign-load-token \
    "$CAP_FILE" "$SD_AID" "$HASH" "$ECC_PRIVATE_KEY" | tr -d '\r\n')"

# test_dm_calculate_install_token_ecc
INSTALL_TOKEN="$("$GPSHELL3_BIN" sign-install-token \
    "$LOAD_FILE_AID" "$APPLET_AID" "$APPLET_AID" "$ECC_PRIVATE_KEY" | tr -d '\r\n')"

# test_dm_install_helloworld_with_tokens_ecc
card --sd "$SD_AID" --kv 1 --key "$SD_KEY" install \
    --hash "$HASH" \
    --load-token "$LOAD_TOKEN" \
    --install-token "$INSTALL_TOKEN" \
    "$CAP_FILE"

check_installed dm

# test_dm_delete_helloworld
card delete "$APPLET_AID"
card delete "$LOAD_FILE_AID"

# test_dm_delete_keys
delete_test_key_version() {
    local version="$1" key_type="$2" command
    # The J3R452 accepts deletion by version and may return receipt data.
    # Check that the entire version was empty before this run and contains only our key.
    jq -e --argjson v "$version" 'all(.keys[]; .keySetVersion != $v)' <<<"$baseline" >/dev/null ||
        fail "Key version already in baseline"
    card --output json list-keys | jq -e --argjson v "$version" --arg t "$key_type" '
        select(.ok) | [.result.keys[] | select(.keySetVersion == $v)] |
        length == 1 and .[0].keyIndex == 1 and .[0].keyType == $t' >/dev/null ||
        fail "Unexpected keys in DM test version"
    printf -v command '80E4008003D201%02X00' "$version"
    card --output json apdu --auth "$command" | jq -e '.ok and .result.statusWord == "9000"' >/dev/null
}
delete_test_key_version 112 "ECC Public Key"
delete_test_key_version 113 "AES"

# test_dm_delete_sd
card delete "$SD_AID"

end_example
echo "Delegated-management ECC flow completed."
