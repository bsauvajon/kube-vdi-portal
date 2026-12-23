variable "debian_image_url" {
  type        = string
  description = "Source Debian cloud image (qcow2) to customize."
  default     = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2"
}

variable "debian_image_checksum" {
  type        = string
  description = "Checksum of debian_image_url, e.g. sha256:<hex>. Pin a real value in CI/prod."
  default     = "none"
}

variable "disk_size" {
  type        = string
  description = "Target disk size after resize (cloud-init growpart expands the rootfs on first boot)."
  default     = "5120M"
}

variable "ssh_username" {
  type    = string
  default = "debian"
}

variable "ssh_password" {
  type      = string
  default   = "packer"
  sensitive = true
}

variable "headless" {
  type    = bool
  default = true
}

variable "accelerator" {
  type        = string
  description = "QEMU accelerator. Use \"tcg\" on hosts/CI runners without KVM."
  default     = "kvm"
}

variable "output_directory" {
  type        = string
  description = "Must be outside the repo checkout — virtiofs-mounted trees can't back qcow2 disk images (sparse files/locks unsupported)."
  default     = "/var/tmp/packer-base-image/output/base-debian"
}

variable "kasmvnc_deb_url" {
  type    = string
  default = "https://github.com/kasmtech/KasmVNC/releases/download/v1.4.0/kasmvncserver_trixie_1.4.0_amd64.deb"
}

variable "selkies_version" {
  type    = string
  default = "2.1.0"
}
