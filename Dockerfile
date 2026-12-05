FROM ubuntu:18.04

RUN apt-get update && \
    apt-get install -y build-essential git ca-certificates wget \
    libpcre3-dev zlib1g-dev

RUN git clone --depth 1 --branch OpenSSL_1_0_1f https://github.com/openssl/openssl /usr/src/openssl

RUN wget http://nginx.org/download/nginx-1.14.0.tar.gz && \
    tar xzf nginx-1.14.0.tar.gz

WORKDIR /nginx-1.14.0

RUN ./configure \
    --with-http_ssl_module \
    --with-openssl=/usr/src/openssl \
    --prefix=/usr/local/nginx && \
    make && \
    make install

WORKDIR /usr/local/nginx

RUN /usr/src/openssl/apps/openssl req -x509 -newkey rsa:2048 \
    -keyout conf/key.pem -out conf/cert.pem \
    -days 365 -nodes -subj "/C=US/ST=NC/L=Chapel Hill/O=Acme/CN=www.example.com"

COPY index.html app.js site.css html/
COPY heartbleed/index.html html/heartbleed/index.html
COPY login-form.html html/demo/index.html
COPY nginx.conf conf/nginx.conf

EXPOSE 4433

CMD ["./sbin/nginx", "-g", "daemon off;"]