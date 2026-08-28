.PHONY: init generate-types run-frontend run-operator run-backend local-up-k3d local-up-k3s local-up-oidc local-down-k3d local-down-k3s local-status clean validate-production-packaging build-customizer-image build-base-image-builder-image build-base-image-k3s e2e-port-proxy

# Point every kubectl below at the cluster this repo actually manages. Without
# it they inherit the user's default context, which is typically some unrelated
# cluster - the failure mode is not a clean error but a "no route to host" or,
# worse, a successful apply against the wrong cluster.
#
# The two local stacks publish their kubeconfig in different places: k3d
# (make local-up-k3d) writes .k3d-kubeconfig into the repo, the full k3s stack
# (make local-up-k3s) uses k3s's own default path. An explicitly exported
# KUBECONFIG always wins - detection only fills the gap.
#
# Both branches check that the cluster is actually *up*, not merely that a
# kubeconfig file exists: make local-down-k3d leaves .k3d-kubeconfig behind
# (only make clean removes it), so trusting the file alone points every kubectl
# at a dead k3d endpoint even when the k3s stack is the one running.
ifeq ($(origin KUBECONFIG), undefined)
  KUBECONFIG := $(shell \
    if systemctl is-active --quiet k3s 2>/dev/null && [ -f /etc/rancher/k3s/k3s.yaml ]; then \
      echo /etc/rancher/k3s/k3s.yaml; \
    elif systemctl is-active --quiet k3s 2>/dev/null && [ -f /etc/rancher/k3s/k3s.yml ]; then \
      echo /etc/rancher/k3s/k3s.yml; \
    elif [ -f .k3d-kubeconfig ] && command -v k3d >/dev/null 2>&1 \
         && [ -n "$$(k3d cluster list --no-headers 2>/dev/null)" ]; then \
      echo "$(CURDIR)/.k3d-kubeconfig"; \
    fi)
  # Exporting an empty value would be read as "use the default context" again,
  # so leave it unset when no local cluster is up (local-status reports that).
  ifneq ($(KUBECONFIG),)
    export KUBECONFIG
  endif
endif

init:
	@echo "==> Initializing Go backend..."
	mkdir -p portal-backend
	cd portal-backend && \
		go mod init kube-vdi/backend && \
		go get k8s.io/client-go@latest k8s.io/apimachinery@latest github.com/gin-gonic/gin && \
		go get github.com/gorilla/websocket@v1.5.3 && \
		go mod tidy

	@echo "==> Initializing React frontend..."
	npx -y create-vite@latest portal-frontend --template react-ts --no-interactive
	cd portal-frontend && npm install

generate-types:
	@echo "==> Generating TypeScript types from Go structs..."
	cd portal-backend && go run cmd/typescriptify/main.go

run-frontend:
	cd portal-frontend && npm run dev

# Operator console (Epic 7) — separate bundle, separate dev server on :5174,
# already allowlisted by the backend's CORS middleware.
run-operator:
	cd portal-operator && npm run dev

run-backend:
	@if [ -f .env.local ]; then \
		echo "==> Running backend with local env configuration..."; \
		bash -c "source .env.local && cd portal-backend && go run cmd/server/main.go"; \
	else \
		echo "==> Running backend in mock mode (no .env.local found)..."; \
		cd portal-backend && go run cmd/server/main.go; \
	fi

# Version mock : k3d + store en mémoire, aucune VM KubeVirt réelle.
local-up-k3d:
	@chmod +x scripts/local-setup.sh scripts/local-cleanup.sh
	@bash scripts/local-setup.sh

# Version complète : stack entière (KubeVirt, Dex, JuiceFS, backend,
# frontend, registre local) déployée 100% dans un k3s installé localement —
# aucun service ni paquet ajouté à l'hôte en dehors de k3s.
local-up-k3s:
	@chmod +x scripts/local-setup-k3s.sh scripts/local-cleanup-k3s.sh
	@bash scripts/local-setup-k3s.sh

local-up-oidc:
	@chmod +x scripts/local-setup-oidc.sh
	@bash scripts/local-setup-oidc.sh

local-down-k3d:
	@chmod +x scripts/local-cleanup.sh
	@bash scripts/local-cleanup.sh

local-down-k3s:
	@chmod +x scripts/local-cleanup-k3s.sh
	@bash scripts/local-cleanup-k3s.sh

local-status:
	@if [ -z "$$KUBECONFIG" ]; then \
		echo "Environnement local non démarré (ni .k3d-kubeconfig, ni k3s actif trouvé)."; \
	else \
		kubectl get nodes,crd,vp,vs -A; \
	fi

clean:
	@echo "==> Cleaning up build binaries and temporary files..."
	rm -rf bin/
	rm -rf portal-backend/bin/
	rm -rf portal-frontend/dist/
	rm -rf portal-operator/dist-operator/
	rm -f .k3d-kubeconfig .env.local
	rm -rf .local-nfs/

validate-production-packaging:
	@chmod +x scripts/validate-production-packaging.sh
	@bash scripts/validate-production-packaging.sh

# CAP-14 (issue #13): e2e du proxy de port applicatif en mode mock, sans
# cluster ni VM réelle (le mock place ip=127.0.0.1 sur les sessions
# démarrées, un stub local joue le service applicatif). Prérequis : go, curl.
e2e-port-proxy:
	@chmod +x scripts/e2e-port-proxy.sh
	@bash scripts/e2e-port-proxy.sh

build-customizer-image:
	@chmod +x scripts/build-customizer-image.sh
	@bash scripts/build-customizer-image.sh

build-base-image-builder-image:
	@chmod +x scripts/build-base-image-builder-image.sh
	@bash scripts/build-base-image-builder-image.sh

# Runs the Packer base-image build as an in-cluster Job instead of the
# host-invasive scripts/build-base-image.sh (no host packages, no
# /etc/rancher/k3s/registries.yaml rewrite, no k3s restart).
build-base-image-k3s:
	@kubectl apply -f deploy/local-k3s/base-image-build-netpol.yaml
	@kubectl delete job/base-image-build -n kube-vdi --ignore-not-found
	@kubectl apply -f deploy/local-k3s/base-image-build-job.yaml
	@echo "==> Waiting for the build pod to be created..."
	@# Anything selecting on the pod errors out with "no matching resources
	@# found" when the Job controller has not created it yet, which it usually
	@# has not this soon after the apply. Wait for it to exist first.
	@until [ -n "$$(kubectl get pod -l app.kubernetes.io/name=base-image-build -n kube-vdi -o name 2>/dev/null)" ]; do sleep 2; done
	@# Not "--for=condition=Ready": the pod can be preempted (this Job asks for
	@# 4Gi and a KVM device, so a running VDI session can crowd it out) or fail
	@# to pull, and Ready would then just hang until the timeout with no output.
	@# Any terminal-ish phase is enough to start streaming logs.
	@until kubectl get pod -l app.kubernetes.io/name=base-image-build -n kube-vdi \
		-o jsonpath='{.items[0].status.phase}' 2>/dev/null | grep -qE 'Running|Succeeded|Failed'; do sleep 2; done
	@kubectl logs -f job/base-image-build -n kube-vdi || true
	@# The Packer build runs for ~20 minutes; "kubectl logs -f" exiting says
	@# nothing about whether it succeeded, so report the Job's own verdict
	@# rather than letting a failed build return 0.
	@kubectl wait --for=condition=complete job/base-image-build -n kube-vdi --timeout=1s 2>/dev/null \
		|| { echo "ERROR: base-image build did not complete successfully:"; \
		     kubectl get job/base-image-build -n kube-vdi; \
		     kubectl describe pod -l app.kubernetes.io/name=base-image-build -n kube-vdi | tail -20; \
		     exit 1; }
	@echo "==> Base image built and imported successfully."
