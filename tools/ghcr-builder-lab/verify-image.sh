#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

if (( $# < 2 || $# > 3 )); then
  printf 'Usage: %s {inventory|index|all} REGISTRY/REPOSITORY@sha256:DIGEST [PLATFORM,PLATFORM,...]\n' "$0" >&2
  exit 2
fi

mode=$1
image=$2
platforms=${3:-}
case "$mode" in
  inventory|index|all) ;;
  *) fail "Unknown mode: $mode" ;;
esac

if [[ ! $image =~ ^([a-z0-9.-]+(:[0-9]+)?)/[a-z0-9]([a-z0-9._/-]*[a-z0-9])?@sha256:[0-9a-f]{64}$ ]]; then
  fail 'Supply a fully qualified image reference by digest (use docker.io for Docker Hub).'
fi
repository=${image%@*}
registry=${repository%%/*}
[[ $registry == *.* || $registry == *:* || $registry == localhost ]] ||
  fail 'Supply an explicit registry hostname.'
index_digest=${image##*@}

for program in docker jq shasum; do
  command -v "$program" >/dev/null || fail "Missing dependency: $program"
done
if [[ $mode != inventory ]]; then
  command -v cosign >/dev/null || fail 'Missing dependency: cosign'
  [[ ${CERTIFICATE_IDENTITY:-} == https://github.com/*/.github/workflows/*@refs/* ]] ||
    fail 'Set CERTIFICATE_IDENTITY to the exact GitHub Actions workflow URI with its ref.'
  # Keep verification in the image repository, including on machines with a global override.
  unset COSIGN_REPOSITORY
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

read_manifest() {
  local ref=$1 file=$2 checksum
  docker buildx imagetools inspect --raw "$ref" > "$file"
  checksum=$(shasum -a 256 "$file")
  [[ sha256:${checksum%% *} == "${ref##*@}" ]] || fail "Manifest bytes do not match $ref"
}

read_manifest "$image" "$scratch/index.json"
jq -er '
  def platform_id:
    .platform
    | if .os == "linux" and .architecture == "arm64" and .variant == "v8"
      then .variant = "" else . end
    | [.os, .architecture, (.variant // "" | select(length > 0))] | join("/");
  if .schemaVersion != 2 or
     (.mediaType != "application/vnd.oci.image.index.v1+json" and
      .mediaType != "application/vnd.docker.distribution.manifest.list.v2+json") or
     (.manifests | type) != "array" then error("Expected a multi-platform index") else
    [.manifests[] |
      if .annotations["vnd.docker.reference.type"] == "attestation-manifest" then empty
      elif (.platform.os // "" | test("^[a-z0-9]+$")) and
           (.platform.architecture // "" | test("^[a-z0-9]+$")) and
           (.platform.os != "unknown" and .platform.architecture != "unknown") and
           (.platform.variant // "" | test("^([a-z0-9]+)?$")) and
           (.digest | test("^sha256:[0-9a-f]{64}$")) and
           (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
            .mediaType == "application/vnd.docker.distribution.manifest.v2+json")
      then [platform_id, .digest]
      else error("Unexpected descriptor or platform: " + (. | tojson)) end] |
    sort_by(.[0]) |
    if length < 2 then error("Expected at least two runnable platform manifests")
    elif (map(.[0]) | unique | length) != length then error("Duplicate platform descriptors")
    else .[] | @tsv end
  end
' "$scratch/index.json" > "$scratch/platforms.tsv"

if [[ -n $platforms ]]; then
  [[ $platforms =~ ^[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?(,[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?)+$ ]] ||
    fail 'Supply at least two comma-separated platforms, for example linux/amd64,linux/arm64.'
  printf '%s\n' "$platforms" | tr ',' '\n' | sed 's|^linux/arm64/v8$|linux/arm64|' |
    LC_ALL=C sort > "$scratch/expected.txt"
  cut -f1 "$scratch/platforms.tsv" > "$scratch/actual.txt"
  diff -u "$scratch/expected.txt" "$scratch/actual.txt" >&2 ||
    fail 'The registry index does not have the expected set of platforms.'
fi

while IFS=$'\t' read -r platform digest; do
  read_manifest "$repository@$digest" "$scratch/child.json"
done < "$scratch/platforms.tsv"

if [[ $mode == inventory ]]; then
  printf 'index\t%s\n' "$index_digest"
  cat "$scratch/platforms.tsv"
  exit 0
fi

verify() {
  local kind=$1 digest=$2 output
  local ref="$repository@$digest"
  printf 'Verifying %s %s\n' "$kind" "$ref" >&2
  output="$scratch/verify.json"
  cosign verify --certificate-identity "$CERTIFICATE_IDENTITY" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --rekor-threshold 1 --output json "$ref" > "$output"
  if [[ -n ${VERIFY_EVIDENCE_DIR:-} ]]; then
    mkdir -p "$VERIFY_EVIDENCE_DIR"
    cp "$output" "$VERIFY_EVIDENCE_DIR/${kind//\//-}.verify.json"
  else
    cat "$output"
  fi
}

verify index "$index_digest"
if [[ $mode == all ]]; then
  while IFS=$'\t' read -r platform digest; do
    verify "$platform" "$digest"
  done < "$scratch/platforms.tsv"
fi
