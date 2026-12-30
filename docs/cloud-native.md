# How AWS, Google Cloud and Azure connect services

Checked 28 December 2026, from search summaries of the linked pages. **Nothing here was tested in a cloud
account**, and most pages were not opened in full.

| Layer | AWS | Google Cloud | Azure |
|---|---|---|---|
| Wire encryption | Nitro hardware, AES-256-GCM; enforced with [VPC Encryption Controls](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-encryption-controls.html) | [Automatic between VMs in a VPC](https://docs.cloud.google.com/security/encryption-in-transit), not over external IPs | [VNet encryption](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-encryption-overview) (DTLS); opt-in, unsupported VMs stay plaintext |
| Caller identity | IAM role, signed requests (SigV4) | Service account, or mesh certificate from CA Service | Entra managed identity, or mesh certificate |
| Discovery and balancing | [VPC Lattice](https://docs.aws.amazon.com/vpc-lattice/latest/ug/what-is-vpc-lattice.html) | [Cloud Service Mesh](https://docs.cloud.google.com/service-mesh/docs/overview) | [Application Network](https://learn.microsoft.com/azure/application-network/overview) (AKS, preview), Container Apps |
| Who may call what | [IAM auth policy](https://docs.aws.amazon.com/vpc-lattice/latest/ug/auth-policies.html) | Mesh authorization policy | [Istio authorization policy](https://learn.microsoft.com/azure/application-network/security) |

## Facts that affect this repository

- **VPC Lattice and gRPC:** needs an HTTPS listener and
  [instance or IP targets](https://docs.aws.amazon.com/vpc-lattice/latest/ug/target-groups.html); routes by
  package, service and method. The client must sign requests, which this repository does not do yet.
- **VPC Lattice and mTLS:** [TLS passthrough](https://docs.aws.amazon.com/vpc-lattice/latest/ug/tls-listeners.html)
  keeps TLS end to end, but limits connections to 10 minutes and auth policies to anonymous principals.
- **Google proxyless gRPC:** Google lists Go, C++, Java and Python. Rust's `tonic-xds` was
  0.1.0-alpha.6 on crates.io. Use Envoy until that is stable.
- **Azure Container Apps:** a Microsoft Q&A answer, not the documentation, says peer encryption does
  not control which app may call which.

## Not confirmed

- VPC Lattice limits for long gRPC streams and idle connections (AWS pages are blocked from the sandbox).
- How often Azure Application Network rotates its certificates.
