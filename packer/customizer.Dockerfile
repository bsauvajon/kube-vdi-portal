# Tool image for the image-build pipeline's disk-conversion init container
# (image_controller.go). Bundles Packer + the hashicorp/qemu plugin's
# runtime deps (qemu-system-x86_64, qemu-utils) + an SSH client, so the
# already-extracted base qcow2 can be booted offline and customized via
# Packer's shell provisioner over SSH.
#
# The Packer template (.pkr.hcl), meta-data and SSH keypair are generated
# per-build by image_controller.go and mounted at runtime — this image only
# carries the toolchain, never a static template (Task 2.2).
#
# Built and published via scripts/build-customizer-image.sh (make build-customizer-image).
FROM ubuntu:24.04

ARG PACKER_VERSION=1.11.2

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        qemu-system-x86 \
        qemu-utils \
        openssh-client \
        curl \
        unzip \
        xorriso \
        ca-certificates \
    && ARCH=$(dpkg --print-architecture) \
    && curl -fL "https://releases.hashicorp.com/packer/${PACKER_VERSION}/packer_${PACKER_VERSION}_linux_${ARCH}.zip" -o "/tmp/packer_${PACKER_VERSION}_linux_${ARCH}.zip" \
    && curl -fL "https://releases.hashicorp.com/packer/${PACKER_VERSION}/packer_${PACKER_VERSION}_SHA256SUMS" -o /tmp/packer.sha256sums \
    && grep "linux_${ARCH}.zip" /tmp/packer.sha256sums | (cd /tmp && sha256sum -c -) \
    && unzip -o "/tmp/packer_${PACKER_VERSION}_linux_${ARCH}.zip" -d /usr/local/bin \
    && rm -f "/tmp/packer_${PACKER_VERSION}_linux_${ARCH}.zip" /tmp/packer.sha256sums \
    && apt-get purge -y unzip \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Pre-install the qemu plugin at image-build time so the conversion init
# container never needs network access (or `packer init`) at build-job runtime.
RUN packer plugins install github.com/hashicorp/qemu

ENTRYPOINT ["packer"]
