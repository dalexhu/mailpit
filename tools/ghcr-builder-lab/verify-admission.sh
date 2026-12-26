#!/usr/bin/env bash
set -euo pipefail

[[ "$IMAGE" == ghcr.io/dalexhu/mailpit-builder-hybrid-lab ]]
[[ $INDEX_DIGEST =~ ^sha256:[0-9a-f]{64}$ && $AMD64_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$INDEX_DIGEST" != "$AMD64_DIGEST" ]]
[[ -n "$GHCR_TOKEN" ]]

lab=$(mktemp -d)
evidence=admission-evidence
namespace=mailpit-ghcr-lab
cluster="mailpit-admission-${GITHUB_RUN_ID}"
kind="$lab/kind-linux-amd64"
scratch_config="$lab/kubeconfig"
mkdir -p "$evidence"
cleanup() {
  if [[ -x "$kind" ]]; then
    "$kind" delete cluster --name "$cluster" >/dev/null 2>&1 || true
  fi
  rm -rf "$lab"
}
trap cleanup EXIT
export KUBECONFIG="$scratch_config"

curl -fsSL --retry 3 https://github.com/kubernetes-sigs/kind/releases/download/v0.29.0/kind-linux-amd64 -o "$kind"
curl -fsSL --retry 3 https://github.com/sigstore/helm-charts/releases/download/policy-controller-0.10.8/policy-controller-0.10.8.tgz -o "$lab/policy-controller.tgz"
(
  cd "$lab"
  sha256sum --check <<'CHECKSUMS'
c72eda46430f065fb45c5f70e7c957cc9209402ef309294821978677c8fb3284  kind-linux-amd64
71ecc9f1168dd7ad04b2f7456c2d492b5ca3e09a31883bb71f6369213ceeb814  policy-controller.tgz
CHECKSUMS
)
chmod +x "$kind"
"$kind" create cluster --name "$cluster" --wait 120s \
  --image kindest/node:v1.33.1@sha256:050072256b9a903bd914c0b2866828150cb229cea0efe5892e2b644d5dd3b34f
helm upgrade --install policy-controller "$lab/policy-controller.tgz" \
  --namespace cosign-system --create-namespace --wait --timeout 5m \
  --set-string webhook.image.version=sha256:0492bb264fb1d9bdc8e3f343ef542cc85b7dd7c7fd8d9524b453c2bd31a1d128 \
  --set-string webhook.configData.no-match-policy=deny \
  --set cosign.webhookTimeoutSeconds.validating=25 \
  --set cosign.webhookTimeoutSeconds.mutating=25
kubectl wait --for=condition=Established crd/clusterimagepolicies.policy.sigstore.dev --timeout=90s
kubectl create namespace "$namespace"

jq -n '{auths: {"ghcr.io": {auth: ((env.GITHUB_ACTOR + ":" + env.GHCR_TOKEN) | @base64)}}}' \
  > "$lab/docker-config.json"
kubectl -n "$namespace" create secret generic ghcr-read \
  --type=kubernetes.io/dockerconfigjson --from-file=".dockerconfigjson=$lab/docker-config.json"
rm -f "$lab/docker-config.json"
unset GHCR_TOKEN

cat > "$evidence/policy.yaml" <<POLICY
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: mailpit-ghcr-hybrid-lab
spec:
  mode: enforce
  images:
    - glob: "$IMAGE@sha256:*"
  authorities:
    - name: fork-signing-workflow
      signatureFormat: bundle
      keyless:
        url: https://fulcio.sigstore.dev
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subject: https://github.com/$GITHUB_WORKFLOW_REF
      attestations:
        - name: cosign-image-signature
          predicateType: https://sigstore.dev/cosign/sign/v1
POLICY
kubectl apply -f "$evidence/policy.yaml"
kubectl wait --for=condition=Ready clusterimagepolicy/mailpit-ghcr-hybrid-lab --timeout=120s
kubectl label namespace "$namespace" policy.sigstore.dev/include=true

probe() {
  local name=$1 digest=$2
  cat <<POD | kubectl -n "$namespace" create --dry-run=server --request-timeout=45s -f - -o json
apiVersion: v1
kind: Pod
metadata:
  name: $name
spec:
  restartPolicy: Never
  imagePullSecrets:
    - name: ghcr-read
  containers:
    - name: mailpit
      image: "$IMAGE@$digest"
POD
}

probe signed-index "$INDEX_DIGEST" > "$evidence/index-admitted.json" 2> "$evidence/index-admission.log"
jq -e --arg ref "$IMAGE@$INDEX_DIGEST" '.spec.containers[0].image == $ref' "$evidence/index-admitted.json" >/dev/null
if probe unsigned-amd64 "$AMD64_DIGEST" > "$evidence/child-response.json" 2> "$evidence/child-rejected.log"; then
  echo 'Admission unexpectedly accepted the unsigned platform manifest.' >&2
  exit 1
fi
cat "$evidence/child-rejected.log"
grep -Eq 'no valid bundles exist in registry|no matching attestations|no signatures found' "$evidence/child-rejected.log"

{
  printf 'Policy Controller v0.15.1, Kubernetes v1.33.1, server-side dry-run\n\n'
  printf -- '- Accepted signed image index: %s@%s\n' "$IMAGE" "$INDEX_DIGEST"
  printf -- '- Rejected unsigned amd64 manifest: %s@%s\n' "$IMAGE" "$AMD64_DIGEST"
} >> "$GITHUB_STEP_SUMMARY"
