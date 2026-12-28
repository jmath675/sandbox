variable "name" {
  type    = string
  default = "agent-mesh"
}

variable "region" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_ids" {
  description = "Subnets for nodes, in at least two availability zones."
  type        = list(string)
}

variable "kubernetes_version" {
  description = "Any version EKS currently supports. Null takes the EKS default."
  type        = string
  default     = null
}

variable "instance_types" {
  type    = list(string)
  default = ["m7i.large"]
}

variable "api_allowed_cidrs" {
  description = "Who may reach the Kubernetes API from the internet. Empty makes it private."
  type        = list(string)
  default     = []
}
