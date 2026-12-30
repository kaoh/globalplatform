# Shared by the Bash examples. The caller enables errexit and pipefail.
fail() { echo "$*" >&2; exit 1; }

inspect_reader() {
    "$GPSHELL3_BIN" --output json inspect-card "$@" | jq -ceS '
        select(.ok and .result.cardPresent) | .result | {reader, selectedIsd, cplc} |
        select((.reader | length > 0) and (.selectedIsd | length > 0) and
               (.cplc.icSerialNumber | test("^[0-9a-fA-F]{8}$"; "i") and
                ascii_upcase != "FFFFFFFF" and . != "00000000"))'
}

prepare_card() {
    if (( $# )) && ! [[ $# == 2 && $1 == --reader && -n $2 ]]; then
        fail "Usage: bash ${0##*/} [--reader NAME]"
    fi
    GPSHELL3_BIN="${GPSHELL3_BIN:-gpshell3}"
    command -v jq >/dev/null || fail "Install jq to read gpshell3 JSON output."
    card_id="$(inspect_reader "$@")" || fail "Select one contact card with --reader NAME."
    reader="$(jq -r .reader <<<"$card_id" | tr -d '\r')"
    isd="$(jq -r .selectedIsd <<<"$card_id" | tr -d '\r')"
    printf 'Contact reader: %s\nISD: %s\n' "$reader" "$isd"
    read -r -p 'Confirm J3R452, SCP03 and exclusive use by typing J3R452: ' answer
    [[ "$answer" == J3R452 ]] || fail "Cancelled"
    read -r -p 'Does the ISD use the shared GPShell default key (40..4F)? [yes/no]: ' answer
    case "$answer" in
        yes|y|ja|j) key=404142434445464748494A4B4C4D4E4F ;;
        no|n|nein) read -rs -p 'Custom shared SCP03 key (hex, hidden): ' key; echo
                   [[ "$key" =~ ^([[:xdigit:]]{32}|[[:xdigit:]]{48}|[[:xdigit:]]{64})$ ]] || fail "Invalid key" ;;
        *) fail "Cancelled" ;;
    esac
    auth=(--sd "$isd" --scp 3 --key "$key")
    starting_inventory="$(inventory)" || fail "Cannot read complete starting inventory"
    check_available "$starting_inventory"
    jq . <<<"$starting_inventory"
    read -r -p 'Use this inventory as the protected baseline. Type RUN: ' answer
    [[ "$answer" == RUN ]] || fail "Cancelled"
}

card() {
    local current
    current="$(inspect_reader --reader "$reader")" || fail "Cannot identify card"
    [[ "$current" == "$card_id" ]] || fail "Card changed"
    "$GPSHELL3_BIN" --reader "$reader" "${auth[@]}" "$@"
}

inventory() {
    local apps keys
    apps="$(card --output json list-apps)" || return 1
    keys="$(card --output json list-keys)" || return 1
    jq -ceS -n --argjson apps "$apps" --argjson keys "$keys" '
        select($apps.ok and $keys.ok) | $apps.result + {keys: $keys.result.keys} |
        select((.applications | type == "array") and (.securityDomains | length > 0)
               and (.loadFiles | length > 0) and (.keys | length > 0))'
}

begin_example() {
    local digest
    digest="$(openssl dgst -sha256 -r "$CAP_FILE")"
    [[ "${digest%% *}" == 728ea21d93b4306c29b779c033a1081659ed0e69eeb1077de80481d8f9652d97 ]] ||
        fail "Use the bundled HelloWorld CAP"
    [[ "$LOAD_FILE_AID" == D0D1D2D3D4D501 && "$APPLET_AID" == D0D1D2D3D4D50101 ]] ||
        fail "Unexpected HelloWorld AIDs"
    baseline="$(inventory)" || fail "Cannot read complete starting inventory"
    [[ "$baseline" == "$starting_inventory" ]] || fail "Card inventory changed before example"
}

check_available() {
    jq -e '([.. | strings | ascii_upcase] |
             all(. != "D0D1D2D3D4D501" and . != "D0D1D2D3D4D50101" and . != "D4D4D4D4D4010101"))
           and (.keys | all(.keySetVersion != 112 and .keySetVersion != 113))' \
        <<<"$1" >/dev/null || fail "Test AID or key version already in use; stopping"
}

check_installed() {
    local state
    state="$(inventory)" || fail "Cannot verify installed objects"
    jq -e --arg flow "$1" --argjson before "$baseline" '
        def app: "D0D1D2D3D4D50101";
        def package: "D0D1D2D3D4D501";
        def domain: "D4D4D4D4D4010101";
        select(any(.applications[]; .aid == app) and
               any(.loadFiles[]; .aid == package and .executableModules == [app])) |
        .applications |= map(select(.aid != app and ($flow == "install" or .aid != domain))) |
        .loadFiles |= map(select(.aid != package)) |
        .securityDomains |= map(select($flow == "install" or .aid != domain)) |
        .keys |= map(select($flow != "dm" or .keyIndex != 1 or
                            (.keySetVersion != 112 and .keySetVersion != 113))) |
        . == $before' <<<"$state" >/dev/null || fail "Unexpected inventory; stopping before deletion"
}

end_example() {
    local final
    final="$(inventory)" || fail "Cannot read final inventory"
    [[ "$final" == "$baseline" ]] || fail "Final inventory differs from starting inventory"
}
