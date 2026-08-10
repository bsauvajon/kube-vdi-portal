#!/bin/bash
# Sets DEV_HASH to a bcrypt(cost=10) hash of the dev sandbox password "password",
# for Dex's staticPasswords. Shared by local-setup-oidc.sh and deploy-demo-sandbox.sh.
# Source this file; do not execute it directly.

DEV_HASH=""

if command -v python3 &>/dev/null; then
    DEV_HASH=$(python3 -c "
import sys
try:
    import bcrypt
    print(bcrypt.hashpw(b'password', bcrypt.gensalt(10)).decode())
except ImportError:
    sys.exit(1)
" 2>/dev/null) || true
fi

if [ -z "${DEV_HASH}" ] && command -v htpasswd &>/dev/null; then
    DEV_HASH=$(htpasswd -bnBC 10 "" "password" 2>/dev/null | tr -d ':\n') || true
fi

if [ -z "${DEV_HASH}" ]; then
    # Hash bcrypt (cost=10) pré-calculé pour le mot de passe "password".
    # Généré avec : python3 -c "import bcrypt; print(bcrypt.hashpw(b'password', bcrypt.gensalt(10)).decode())"
    DEV_HASH='$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
    echo "  [!] Ni python3-bcrypt ni htpasswd trouvé — utilisation du hash pré-calculé."
fi
