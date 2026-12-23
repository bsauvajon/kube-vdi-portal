# Builds the KasmVNC-enabled base image used by VdiProfile (base-debian).
# `packer build packer/base-image.pkr.hcl` produces a qcow2 artifact under
# var.output_directory — identical in local dev and CI/prod. Pushing the
# result into a registry is environment-specific and lives outside this
# template (see scripts/import-local.sh for the k3d/local-registry flow).

packer {
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

source "qemu" "base-debian" {
  iso_url      = var.debian_image_url
  iso_checksum = var.debian_image_checksum
  disk_image   = true
  disk_size    = var.disk_size
  format       = "qcow2"
  accelerator  = var.accelerator
  headless     = var.headless

  # NoCloud cloud-init seed: enables SSH auth and rootfs growpart on boot,
  # replacing the old virt-resize/qemu-nbd/chroot/grub-install dance.
  cd_files = ["http/meta-data", "http/user-data"]
  cd_label = "cidata"

  net_device     = "virtio-net"
  disk_interface = "virtio"

  ssh_username = var.ssh_username
  ssh_password = var.ssh_password
  ssh_timeout  = "10m"

  shutdown_command = "sudo shutdown -P now"

  output_directory = var.output_directory
  vm_name           = "base-debian.qcow2"
}

build {
  sources = ["source.qemu.base-debian"]

  provisioner "shell" {
    script            = "scripts/provision.sh"
    execute_command   = "sudo -S -E sh -c '{{ .Vars }} bash {{ .Path }}'"
    environment_vars  = [
      "KASMVNC_DEB_URL=${var.kasmvnc_deb_url}",
      "SELKIES_VERSION=${var.selkies_version}",
    ]
  }
}
