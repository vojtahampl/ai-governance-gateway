#!/usr/bin/env bash
# Generate a self-signed TLS certificate for local development.
# For production, replace certs/cert.pem and certs/key.pem with a real certificate
# (e.g. from Let's Encrypt via certbot).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="$SCRIPT_DIR/certs"

mkdir -p "$CERTS_DIR"

if [[ -f "$CERTS_DIR/cert.pem" && -f "$CERTS_DIR/key.pem" ]]; then
    echo "Certificates already exist at $CERTS_DIR — skipping generation."
    echo "Delete them and re-run this script to regenerate."
    exit 0
fi

openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
    -keyout "$CERTS_DIR/key.pem" \
    -out    "$CERTS_DIR/cert.pem" \
    -subj   "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

echo ""
echo "Self-signed certificate generated:"
echo "  cert: $CERTS_DIR/cert.pem"
echo "  key:  $CERTS_DIR/key.pem"
echo ""
echo "NOTE: Browsers will show a security warning — this is expected for self-signed certs."
echo "      For production, replace these files with a certificate from Let's Encrypt:"
echo "      https://certbot.eff.org"
