#!/usr/bin/env bash
# Installs Linkerd. Needs kubectl, helm and openssl.
#   deploy/linkerd/install.sh           two replicas of each control plane component
#   LINKERD_HA=false install.sh         for a small test cluster
#
# Creates the certificates here, so the trust anchor's private key never enters the cluster. Keep
# $PKI_DIR/ca.key offline: you need it to renew the issuer certificate, which lasts one year. Running
# this again in its last 30 days renews it.
# deploy/aws automates that renewal instead.
set -euo pipefail
version=${LINKERD_VERSION:-2026.6.3} # edge-26.6.3, the release behind Linkerd 2.20
gateway_api=${GATEWAY_API_VERSION:-v1.7.1}
pki=${PKI_DIR:-./linkerd-pki}
repo=${LINKERD_REPO:-https://helm.linkerd.io/edge}

# A different root would cut running pods off from each other.
trusted=$(kubectl -n linkerd get configmap linkerd-identity-trust-roots --ignore-not-found \
  -o jsonpath='{.data.ca-bundle\.crt}')
if [[ $trusted && $trusted != "$(cat "$pki/ca.crt" 2>/dev/null)" ]]; then
  echo "This cluster trusts a different root than $pki/ca.crt. Set PKI_DIR to the folder used to install it." >&2
  exit 1
fi
if [[ ! -e $pki/ca.crt ]]; then
  mkdir -p "$pki" && chmod 700 "$pki"
  openssl ecparam -name prime256v1 -genkey -noout -out "$pki/ca.key"
  openssl req -x509 -new -key "$pki/ca.key" -sha256 -days 3650 -subj /CN=root.linkerd.cluster.local \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$pki/ca.crt"
fi
if ! openssl x509 -checkend $((30 * 86400)) -noout -in "$pki/issuer.crt" >/dev/null 2>&1; then
  rm -f "$pki/issuer.crt" # so an interrupted renewal is noticed next time
  openssl ecparam -name prime256v1 -genkey -noout -out "$pki/issuer.key"
  openssl req -new -key "$pki/issuer.key" -subj /CN=identity.linkerd.cluster.local -out "$pki/issuer.csr"
  openssl x509 -req -in "$pki/issuer.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -sha256 -days 365 \
    -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign') \
    -out "$pki/issuer.crt"
fi

kubectl apply --server-side -f \
  "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api/standard-install.yaml"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
helm pull linkerd-control-plane --repo "$repo" --version "$version" --untar --untardir "$work"
ha=(); [[ ${LINKERD_HA:-true} == true ]] && ha=(-f "$work/linkerd-control-plane/values-ha.yaml")
helm upgrade --install linkerd-crds linkerd-crds --repo "$repo" --version "$version" -n linkerd --create-namespace --wait
helm upgrade --install linkerd-control-plane "$work/linkerd-control-plane" -n linkerd --wait "${ha[@]}" \
  --set-file identityTrustAnchorsPEM="$pki/ca.crt" \
  --set-file identity.issuer.tls.crtPEM="$pki/issuer.crt" \
  --set-file identity.issuer.tls.keyPEM="$pki/issuer.key"
