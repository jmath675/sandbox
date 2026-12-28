# A secure networking wrapper for services in any language

**Recommendation:** put security in a separate process (a sidecar) that adds mTLS around plain TCP,
written in Rust, with certificates from an existing issuer. Offer the same code as a shared library
only where a second process is impossible. `crates/secure-proxy` is a working prototype of both.

```text
client app --plaintext, loopback--> outbound ==mTLS==> inbound --plaintext, loopback--> server app
```

The proxy forwards bytes without parsing them, so it does not care about language or protocol.
`crates/secure-proxy/demo/run.sh` runs a Python server that loads the library in-process, a Node
client going through the sidecar, and OpenSSL as an independent check. A Rust test sends unmodified
gRPC through both ends.

## How can we package code from other languages, like DLLs?

| Method | Works from | Isolation | Use it when |
|---|---|---|---|
| Separate process (sidecar) | Everything | Strong: own memory, can hold the keys | Default |
| C ABI shared library (`.dll`, `.so`, `.dylib`) | Any language with a C FFI | None: a crash takes the host down | One process only, e.g. desktop or mobile |
| [UniFFI](https://docs.rs/crate/uniffi/latest) | Kotlin, Swift, Python, Ruby and others | None (it is a C ABI underneath) | You want idiomatic bindings generated from Rust |
| WebAssembly | Hosts that embed a runtime | Strong sandbox | Running other people's plugins inside your process |

- Rust has no stable ABI of its own, so a library boundary must be C: pointers, integers and C
  strings. `secure-proxy` exports three functions (`include/secure_proxy.h`).
- The release library is about 5 MB stripped on Linux.
- A DLL still needs one build per operating system and CPU, and a binding per language.
- In the opposite direction, wrapping someone else's DLL so that Rust calls it is also possible, but
  its memory bugs then become yours. Run it in its own process behind the proxy instead.

## Is there a better language for HTTP to gRPC? What does gRPC need?

On the wire, a gRPC call needs
([specification](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)):

1. HTTP/2, as `POST /package.Service/Method`
2. `content-type: application/grpc` and `te: trailers`
3. Each message prefixed by 5 bytes: a compression flag and a 4-byte length
4. The result in HTTP **trailers** (`grpc-status`), after the body
5. Usually protobuf, though the protocol does not require it

Trailers are why a plain HTTP/1 proxy or a browser `fetch` cannot speak it. Any language with a
complete HTTP/2 library can.

| | Strength | Weakness |
|---|---|---|
| Go | [grpc-gateway](https://github.com/grpc-ecosystem/grpc-gateway) already does this and is widely used | Generated code and a second language next to your Rust services |
| Rust | Fits in your axum app, no garbage collector, memory safe | You maintain the transcoder (this repository) |
| C++ (Envoy) | Has a built-in gRPC-JSON transcoder filter, configuration only | Another service to run |

With axum and tonic already in place, stay with Rust. Starting from nothing and wanting to write no
code, use Envoy or grpc-gateway.

## Can we reverse engineer open source crates at a lower level?

It isn't necessary, because the lower layers are public API:

- **HTTP to gRPC:** `tonic::client::Grpc` accepts any codec, and that is all the gateway needed.
- **mTLS:** `rustls` has a public hook for certificate verification. The prototype replaces only the
  host name check with an identity check; the chain check and all cryptography remain rustls's.

Two production meshes are built from the same parts, and are the best code to read:
[Istio's ztunnel](https://github.com/istio/ztunnel) and
[linkerd2-proxy](https://github.com/linkerd/linkerd2-proxy). Both manifests list `tokio-rustls` and
`tonic`. Do not fork TLS code: you would have to carry every future security fix yourself.

## What language is most used for network or endpoint security?

I found no survey that settles this. By what the major tools are written in:

- **C and C++** have the largest installed base: OpenSSL, Envoy, nginx, Suricata, and
  operating system and kernel components.
- **Go** dominates the control plane and PKI: SPIRE, Vault, cert-manager, Istio's control plane.
- **Rust** is a common choice for new data-plane code: ztunnel, linkerd2-proxy, Cloudflare's Pingora.

Istio [first built ztunnel on Envoy, then chose Rust](https://istio.io/latest/blog/2023/rust-based-ztunnel/).
NSA and CISA
[recommend memory-safe languages](https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development),
which include both Go and Rust. Use Rust for the proxy, and existing Go tools for certificates.

## Where are mTLS and PKI established?

They are two different things, at two different times:

| | PKI | mTLS |
|---|---|---|
| What | Who issues certificates and who trusts them | Both ends prove who they are |
| When | Before any connection, then again at each renewal | During the TLS handshake of each connection |
| Where | An issuer (CA), plus an agent that delivers certificates to each machine | Wherever TLS ends: here, the two proxies |

Consequences for the design:

- **Whatever terminates TLS is what is authenticated.** Between proxy and app the traffic is
  plaintext, so the prototype refuses to start unless that side is a loopback address. Any other
  process on the same machine can still reach the app directly.
- **A valid certificate is not permission.** After the handshake, the proxy checks the peer's
  [SPIFFE ID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) against an exact list.
- **Use a private CA for client certificates.** Public CAs are
  [withdrawing the client-authentication usage](https://news.apache.org/foundation/entry/the-public-ca-clientauth-eku-sunset-what-apache-software-deployers-need-to-know)
  from public certificates. Published dates conflict and I could not open Chrome's own policy page,
  so check it if you use public certificates for mTLS today.
- **Prefer short-lived certificates** over revocation. The prototype re-reads its files on a timer.

Issuers to choose from: SPIRE (any platform, short-lived by default), cert-manager (Kubernetes),
Vault, or a cloud provider's private CA.

## What the prototype does and does not do

Tested: refusal of plaintext, missing certificates, TLS 1.2, unlisted identities, a rogue CA
with a copied identity (both directions) and certificates with two identities; certificate rotation
while running; and unsafe configuration failing at startup. Rejected peers never reach the service.

Before production it would need:

- A real issuer. `secure-proxy dev-pki` is for development only, and the proxy has no
  revocation checks.
- The caller's identity passed to the app. A byte-level proxy cannot add a header; the usual answers
  are the PROXY protocol or terminating HTTP in the proxy.
- Idle timeouts, graceful draining, metrics and structured logs. Established connections are not
  cut when a certificate expires or an identity is removed from the list.
- Tests on Windows and macOS, and an outside security review.

If you run Kubernetes, Istio ambient or Linkerd already provides this. The custom wrapper makes
sense for machines, desktops and edge devices that a mesh does not reach.
