#!/bin/bash
cd /openssl
while true; do
  /openssl/apps/openssl s_server \
    -key key.pem -cert cert.pem \
    -accept 4433 -WWW
  echo "Connexion terminée, redémarrage du serveur..."
done