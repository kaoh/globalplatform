#!/usr/bin/env bash
set -euo pipefail

mode=${1:?expected build or release}
targets=(linux-static macos-static windows-static sdk-x64 sdk-x86)
case "$mode" in
  build) targets+=(linux-dynamic macos-dynamic windows-dynamic) ;;
  release) ;;
  *) exit 2 ;;
esac

docker build -t gpshell-native-grype - < .github/native-audit/Dockerfile
db=$(mktemp -d)
trap 'rm -rf "$db"' EXIT
mkdir -p reports
grype=(docker run --rm --tmpfs /tmp:mode=1777 --user "$(id -u):$(id -g)" -e GRYPE_DB_CACHE_DIR=/db
       -v "$db:/db" -v "$PWD/inventories:/input:ro" gpshell-native-grype)
"${grype[@]}" db update
"${grype[@]}" db status
for target in "${targets[@]}"; do
  file="native-$target.cdx.json"
  jq -e --arg target "$target" '.metadata.component.name == $target and (.components | length > 0)' \
    "inventories/$file" >/dev/null
  distro=()
  if jq -e '.components | any(.purl | startswith("pkg:deb/ubuntu/"))' "inventories/$file" >/dev/null; then
    version=$(jq -er '.metadata.properties[] | select(.name == "ubuntu:version") | .value' "inventories/$file")
    distro=(--distro "ubuntu:$version")
  fi
  "${grype[@]}" "sbom:/input/$file" "${distro[@]}" -o json > "reports/$target.json"
  jq -er --arg target "$target" '
    "### " + $target + " — " + (.matches | length | tostring) + " matches",
    (.matches | group_by([.artifact.name, .artifact.version, .vulnerability.severity])[] |
      "- " + .[0].artifact.name + " " + .[0].artifact.version + " · " +
      .[0].vulnerability.severity + " (" + (length | tostring) + ")")
  ' "reports/$target.json" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
done
if [[ $mode == release ]] && jq -se 'any(.[].matches[]; .vulnerability.severity | IN("High","Critical"))' reports/*.json >/dev/null; then
  echo 'High or Critical release findings require review. See the JSON reports.' >&2
  exit 1
fi
