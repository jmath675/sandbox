output "cluster_name" {
  value = aws_eks_cluster.this.name
}

output "region" {
  value = var.region
}

output "vpc_id" {
  value = var.vpc_id
}

output "mesh_ca_arn" {
  value = aws_acmpca_certificate_authority_certificate.mesh.certificate_authority_arn
}

output "mesh_ca_certificate" {
  description = "Public certificate that every proxy trusts."
  value       = aws_acmpca_certificate.mesh.certificate
}

output "registry" {
  value = split("/", aws_ecr_repository.this["gateway"].repository_url)[0]
}
