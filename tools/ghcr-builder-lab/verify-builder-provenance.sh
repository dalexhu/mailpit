#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

if (( $# < 1 || $# > 2 )); then
  printf 'Usage: %s REGISTRY/REPOSITORY@sha256:DIGEST [PLATFORM,PLATFORM,...]\n' "$0" >&2
  exit 2
fi
image=$1
platforms=${2:-}
[[ $image =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$ ]] ||
  fail 'Supply a fully qualified image reference by digest.'
repository=${image%@*}
registry=${repository%%/*}
[[ $registry == *.* || $registry == *:* || $registry == localhost ]] ||
  fail 'Supply an explicit registry hostname.'
[[ ${BUILDER_CERTIFICATE_IDENTITY:-} == https://github.com/*/.github/workflows/*@* ]] ||
  fail 'Set BUILDER_CERTIFICATE_IDENTITY to the exact reusable workflow certificate URI.'
[[ ${SOURCE_REPOSITORY:-} =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] ||
  fail 'Set SOURCE_REPOSITORY to the expected calling GitHub repository (owner/repo).'
for program in oras jq shasum cosign; do
  command -v "$program" >/dev/null || fail "Missing dependency: $program"
done
unset COSIGN_REPOSITORY

issuer=https://token.actions.githubusercontent.com
predicate=https://slsa.dev/provenance/v1
verify_args=(
  --experimental-oci11
  --certificate-identity "$BUILDER_CERTIFICATE_IDENTITY"
  --certificate-oidc-issuer "$issuer"
  --certificate-github-workflow-repository "$SOURCE_REPOSITORY"
  --rekor-threshold 1
)
if [[ -n ${SOURCE_REF:-} ]]; then
  verify_args+=(--certificate-github-workflow-ref "$SOURCE_REF")
fi
if [[ -n ${SOURCE_SHA:-} ]]; then
  verify_args+=(--certificate-github-workflow-sha "$SOURCE_SHA")
fi
if [[ -n ${SOURCE_TRIGGER:-} ]]; then
  verify_args+=(--certificate-github-workflow-trigger "$SOURCE_TRIGGER")
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
evidence=${VERIFY_EVIDENCE_DIR:-$scratch}
mkdir -p "$evidence"

check_sha256() {
  local file=$1 digest=$2 checksum
  checksum=$(shasum -a 256 "$file")
  [[ sha256:${checksum%% *} == "$digest" ]] || fail "Downloaded bytes do not match $digest"
}

oras manifest fetch --output "$evidence/index.json" "$image"
check_sha256 "$evidence/index.json" "${image##*@}"
jq -er '
  def annotation($key): .annotations["vnd.docker.reference." + $key];
  def manifest: (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
                 .mediaType == "application/vnd.docker.distribution.manifest.v2+json") and
                (.digest | test("^sha256:[0-9a-f]{64}$"));
  def platform_name:
    .platform
    | if .os == "linux" and .architecture == "arm64" and .variant == "v8"
      then .variant = "" else . end
    | [.os, .architecture, (.variant // "" | select(length > 0))] | join("/");
  if .schemaVersion != 2 or
     (.mediaType != "application/vnd.oci.image.index.v1+json" and
      .mediaType != "application/vnd.docker.distribution.manifest.list.v2+json") or
     (.manifests | type) != "array" then error("Expected a multi-platform index") else
    .manifests as $all
    | [$all[] | select(annotation("type") == "attestation-manifest")] as $attestations
    | [$all[] | select(annotation("type") != "attestation-manifest") |
        if manifest and (.platform | type == "object") and
           .platform.os != "unknown" and .platform.architecture != "unknown" and
           (platform_name | test("^[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?$"))
        then {platform: platform_name, digest} else error("Invalid platform manifest") end] as $images
    | if ($images | length) < 2 or ($images | map(.platform) | unique | length) != ($images | length)
      then error("Expected at least two distinct platforms")
      elif ($images | map(.digest) | unique | length) != ($images | length)
      then error("Duplicate platform manifest digest")
      elif ($attestations | length) != ($images | length)
      then error("Expected one attestation manifest per platform")
      else $images | sort_by(.platform) | .[] as $image
      | [$attestations[] | select(annotation("digest") == $image.digest and manifest)] as $matches
      | if ($matches | length) != 1 then error("Missing or duplicate attestation for " + $image.platform)
        else [$image.platform, $image.digest, $matches[0].digest] | @tsv end
      end
  end
' "$evidence/index.json" > "$evidence/digests.tsv"

if [[ -n "$platforms" ]]; then
  [[ $platforms =~ ^[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?(,[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?)+$ ]] ||
    fail 'Supply at least two comma-separated platforms.'
  printf '%s\n' "$platforms" | tr ',' '\n' | sed 's|^linux/arm64/v8$|linux/arm64|' |
    LC_ALL=C sort > "$scratch/expected.txt"
  cut -f1 "$evidence/digests.tsv" > "$scratch/actual.txt"
  diff -u "$scratch/expected.txt" "$scratch/actual.txt" >&2 ||
    fail 'The registry index has a different set of platforms.'
fi

while IFS=$'\t' read -r platform platform_digest attestation_digest; do
  # Fetch both manifests by digest. Verify the signed BuildKit attestation before using its provenance.
  target="$evidence/${platform//\//-}"
  oras manifest fetch --output "$scratch/child.json" "$repository@$platform_digest"
  check_sha256 "$scratch/child.json" "$platform_digest"
  oras manifest fetch --output "$target.attestation.json" "$repository@$attestation_digest"
  check_sha256 "$target.attestation.json" "$attestation_digest"

  cosign verify "${verify_args[@]}" "$repository@$attestation_digest" > "$target.verify.json"
  blob=$(jq -er --arg predicate "$predicate" --arg platform "$platform_digest" '
    if .schemaVersion != 2 or
       (.subject != null and .subject.digest != $platform)
    then error("Attestation manifest subject does not match the platform")
    else [.layers[] | select(
      .mediaType == "application/vnd.in-toto+json" and
      .annotations["in-toto.io/predicate-type"] == $predicate
    )] |
    if length != 1 or (.[0].digest | test("^sha256:[0-9a-f]{64}$") | not)
    then error("Expected exactly one SLSA v1 provenance blob") else .[0].digest end
    end
  ' "$target.attestation.json")
  oras blob fetch --output "$target.provenance.json" "$repository@$blob"
  check_sha256 "$target.provenance.json" "$blob"
  jq -e --arg predicate "$predicate" --arg digest "${platform_digest#sha256:}" '
    ._type == "https://in-toto.io/Statement/v1" and .predicateType == $predicate and
    (.predicate.buildDefinition | type == "object") and any(.subject[]?; .digest.sha256 == $digest)
  ' "$target.provenance.json" >/dev/null || fail "Signed provenance does not bind $platform_digest"
  printf 'Verified %s  platform=%s  attestation=%s\n' "$platform" "$platform_digest" "$attestation_digest"
done < "$evidence/digests.tsv"
