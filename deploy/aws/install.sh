#!/usr/bin/env bash
# Installs the mesh and the app on the cluster that deploy/aws/terraform created.
# Needs: aws, terraform, kubectl, helm, envsubst, and images pushed with tag $TAG.
set -euo pipefail
cd "$(dirname "$0")"
: "${TAG:?image tag}" "${HOST:?public host name}" "${TLS_CERTIFICATE_ARN:?ACM certificate for HOST}"
: "${LB_SUBNET_CIDR_A:?}" "${LB_SUBNET_CIDR_B:?CIDRs of the public subnets}"
linkerd=${LINKERD_VERSION:-2026.6.3} # edge-26.6.3, the release behind Linkerd 2.20

out() { terraform -chdir=terraform output -raw "$1"; }
AWS_REGION=$(out region) MESH_CA_ARN=$(out mesh_ca_arn) REGISTRY=$(out registry) CLUSTER=$(out cluster_name)
export AWS_REGION MESH_CA_ARN REGISTRY CLUSTER TAG HOST TLS_CERTIFICATE_ARN LB_SUBNET_CIDR_A LB_SUBNET_CIDR_B
aws eks update-kubeconfig --region "$AWS_REGION" --name "$CLUSTER"

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
chart() { helm upgrade --install "$1" "$1" --repo "$2" --version "$3" -n "$4" --create-namespace --wait "${@:5}"; }

echo "== load balancer controller and certificate controllers"
chart aws-load-balancer-controller https://aws.github.io/eks-charts 3.8.0 kube-system \
  --set clusterName="$CLUSTER" --set region="$AWS_REGION" --set vpcId="$(out vpc_id)" \
  --set serviceAccount.name=aws-load-balancer-controller
chart cert-manager https://charts.jetstack.io v1.22.0 cert-manager --set crds.enabled=true
chart aws-privateca-issuer https://cert-manager.github.io/aws-privateca-issuer 1.9.2 cert-manager \
  --set serviceAccount.name=aws-privateca-issuer

echo "== mesh identity: root certificate, then an issuer signed by it"
kubectl create namespace linkerd --dry-run=client -o yaml | kubectl apply -f -
out mesh_ca_certificate >"$work/ca.crt"
kubectl -n linkerd create configmap linkerd-identity-trust-roots --from-file=ca-bundle.crt="$work/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -
# shellcheck disable=SC2016
envsubst '$MESH_CA_ARN $AWS_REGION' <k8s/mesh-identity.yaml | kubectl apply -f -
kubectl -n linkerd wait --for=condition=Ready certificate/linkerd-identity-issuer --timeout=2m

echo "== Linkerd"
kubectl apply --server-side -f \
  https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.1/standard-install.yaml
repo=https://helm.linkerd.io/edge
helm pull linkerd-control-plane --repo $repo --version "$linkerd" --untar --untardir "$work"
chart linkerd-crds $repo "$linkerd" linkerd
helm upgrade --install linkerd-control-plane "$work/linkerd-control-plane" -n linkerd --wait \
  -f "$work/linkerd-control-plane/values-ha.yaml" \
  --set identity.externalCA=true --set identity.issuer.scheme=kubernetes.io/tls

echo "== app"
kubectl kustomize k8s | envsubst | kubectl apply -f -
for d in agent gateway; do kubectl -n demo rollout status "deploy/$d" --timeout=3m; done
kubectl -n demo get ingress gateway
