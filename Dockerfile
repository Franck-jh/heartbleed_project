FROM ubuntu:18.04

RUN apt-get update && \
    apt-get install -y build-essential git ca-certificates

RUN git clone --depth 1 --branch OpenSSL_1_0_1f https://github.com/openssl/openssl && \
    cd openssl && \
    ./config && \
    make && \
    make install_sw

WORKDIR /openssl

RUN /openssl/apps/openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem \
    -days 365 -nodes -subj "/C=US/ST=NC/L=Chapel Hill/O=Acme/CN=www.example.com"

# Le formulaire de login devient la page d'accueil servie par le serveur.
COPY login-form.html index.html

EXPOSE 4433

# -WWW (majuscules) = mode "serveur de fichiers" : sert les fichiers du
# répertoire courant (ici /openssl) au lieu de la page de diagnostic par
# défaut que renvoie -www (minuscules).
ENTRYPOINT ["/openssl/apps/openssl", "s_server", "-key", "key.pem", "-cert", "cert.pem", "-accept", "4433", "-WWW"]