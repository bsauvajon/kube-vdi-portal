# Tool image to run the base-image Packer build (packer/base-image.pkr.hcl) as
# an in-cluster Kubernetes Job instead of scripts/build-base-image.sh on the
# host — avoids installing packer/qemu/podman on the host and the host-level
# side effects of scripts/import-local.sh (editing /etc/hosts, rewriting
# /etc/rancher/k3s/registries.yaml, restarting the k3s service).
#
# Unlike packer/customizer.Dockerfile (whose templates are generated/mounted
# per-build by image_controller.go), base-image.pkr.hcl and its dependencies
# are static, so they're baked into the image at build time.
#
# Built and published via scripts/build-base-image-builder-image.sh
# (make build-base-image-builder-image).
FROM ubuntu:24.04

ARG PACKER_VERSION=1.11.2

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        qemu-system-x86 \
        qemu-utils \
        podman \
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

# Pre-install the qemu plugin at image-build time so the Job never needs
# network access to the plugin registry at runtime.
RUN packer plugins install github.com/hashicorp/qemu

WORKDIR /packer
COPY base-image.pkr.hcl variables.pkr.hcl ./
COPY http/ ./http/
COPY scripts/provision.sh ./scripts/provision.sh
COPY scripts/build-in-cluster.sh /usr/local/bin/build-in-cluster.sh

ENTRYPOINT ["/usr/local/bin/build-in-cluster.sh"]
