#!/usr/bin/env bash
# Installs Istio in ambient mode. Needs kubectl and helm.
set -euo pipefail
version=${ISTIO_VERSION:-1.32.2}
gateway_api=${GATEWAY_API_VERSION:-v1.7.1}
# The older storage.googleapis.com, gcr.io and registry.istio.io locations were shut down on
# 16 December 2026.
repo=https://blob.istio.io/istio-release/charts

kubectl apply --server-side -f \
  "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api/standard-install.yaml"
chart() { helm upgrade --install "$1" "$2" --repo "$repo" --version "$version" -n istio-system --create-namespace --wait "${@:3}"; }
chart istio-base base
chart istiod istiod --set profile=ambient --set global.hub=docker.io/istio
chart istio-cni cni --set profile=ambient --set global.hub=docker.io/istio
chart ztunnel ztunnel --set hub=docker.io/istio
