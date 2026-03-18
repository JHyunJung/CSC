#!/bin/bash
# Generate a self-signed development keystore for local TLS
# DO NOT use in production — use a proper certificate

set -euo pipefail

KEYSTORE_DIR="./docker/secrets"
KEYSTORE_FILE="${KEYSTORE_DIR}/csc-rssp-dev.p12"
DEV_KEYSTORE_CLASSPATH="./app/src/main/resources/keystore/csc-rssp-dev.p12"
ALIAS="csc-rssp"
PASSWORD="${SSL_KEYSTORE_PASSWORD:-changeme}"
VALIDITY_DAYS=3650  # 10 years for dev

mkdir -p "${KEYSTORE_DIR}"
mkdir -p "$(dirname "${DEV_KEYSTORE_CLASSPATH}")"

echo "Generating development self-signed keystore..."

keytool -genkeypair \
    -alias "${ALIAS}" \
    -keyalg RSA \
    -keysize 4096 \
    -sigalg SHA256withRSA \
    -validity "${VALIDITY_DAYS}" \
    -dname "CN=localhost, OU=Dev, O=CSC RSSP, L=Seoul, ST=Seoul, C=KR" \
    -ext "SAN=dns:localhost,ip:127.0.0.1" \
    -storetype PKCS12 \
    -keystore "${KEYSTORE_FILE}" \
    -storepass "${PASSWORD}" \
    -keypass "${PASSWORD}"

# Copy to classpath resources for application-local.yml reference
cp "${KEYSTORE_FILE}" "${DEV_KEYSTORE_CLASSPATH}"

echo "Keystore generated: ${KEYSTORE_FILE}"
echo "Classpath copy: ${DEV_KEYSTORE_CLASSPATH}"
echo ""
echo "Add to application-local.yml:"
echo "  server.ssl.key-store: classpath:keystore/csc-rssp-dev.p12"
echo "  server.ssl.key-store-password: ${PASSWORD}"
