#!/bin/bash
# scripts/local-cleanup-k3s.sh
# Désinstalle complètement k3s et tout ce qu'il contenait (KubeVirt, Keycloak,
# JuiceFS, backend, frontend, registre local) — aucun autre nettoyage hôte
# n'est nécessaire puisque toute la stack vivait dans k3s.
set -e

if command -v k3s-uninstall.sh &>/dev/null; then
    echo "==> Désinstallation de k3s..."
    k3s-uninstall.sh
    echo "  [OK] k3s désinstallé."
elif [ -f /usr/local/bin/k3s-uninstall.sh ]; then
    echo "==> Désinstallation de k3s..."
    /usr/local/bin/k3s-uninstall.sh
    echo "  [OK] k3s désinstallé."
else
    echo "  [OK] k3s n'est pas installé, rien à nettoyer."
fi

rm -f /etc/rancher/k3s/registries.yaml 2>/dev/null || true
