#!/usr/bin/env bash
# Python server (shared library, in-process) <==mTLS==> sidecar binary <-- Node client.
# OpenSSL then checks the listener independently. Needs python3, node and openssl.
set -euo pipefail
cd "$(dirname "$0")/../../.."
cargo build -q -p secure-proxy
target=${CARGO_TARGET_DIR:-target}/debug
case $(uname) in Darwin) library=$target/libsecure_proxy.dylib ;; *) library=$target/libsecure_proxy.so ;; esac
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

"$target/secure-proxy" dev-pki "$work" server=spiffe://demo/server client=spiffe://demo/client
mkfifo "$work/server" "$work/sidecar"
python3 crates/secure-proxy/demo/server.py "$library" "$work" >"$work/server" &
read -r port <"$work/server"

cat >"$work/client.json" <<JSON
{"mode": "outbound", "listen": "127.0.0.1:0", "upstream": "127.0.0.1:$port",
 "cert": "$work/client.pem", "key": "$work/client.key", "trust_bundle": "$work/ca.pem",
 "allow": ["spiffe://demo/server"]}
JSON
"$target/secure-proxy" run "$work/client.json" >"$work/sidecar" &
read -r _ _ address <"$work/sidecar"

echo "== Node, through the sidecar"
node -e 'fetch(process.argv[1]).then(async r => process.stdout.write(`${r.status} ${await r.text()}`))' \
  "http://$address/from-node"

request='GET /from-openssl HTTP/1.0\r\n\r\n'
tls() { printf "$request" | timeout 5 openssl s_client -quiet -connect "127.0.0.1:$port" -CAfile "$work/ca.pem" "$@" 2>&1 || true; }
echo "== OpenSSL with a client certificate"
tls -cert "$work/client.pem" -key "$work/client.key" -ign_eof | grep "hello from Python"
echo "== OpenSSL without one"
reply=$(tls -ign_eof)
grep -q "hello" <<<"$reply" && { echo "NOT REFUSED"; exit 1; }
grep -o "alert certificate required" <<<"$reply" | head -1
echo "== OpenSSL limited to TLS 1.2"
reply=$(tls -tls1_2 -cert "$work/client.pem" -key "$work/client.key" -ign_eof)
grep -q "hello" <<<"$reply" && { echo "NOT REFUSED"; exit 1; }
grep -o "alert protocol version" <<<"$reply" | head -1
echo ok
