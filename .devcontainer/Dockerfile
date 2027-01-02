FROM mcr.microsoft.com/devcontainers/rust:2-1-trixie@sha256:b7d424781c0e8b5b2897f0c57cb69a15675cc2bbd260be24dce6e0672914830e

# trixie only has mold 2.37.1
ADD --checksum=sha256:3174680d11e98014a3e40f4c9e7746bdb895154762d711d017cf55fd2e5ca02d https://github.com/rui314/mold/releases/download/v3.2.0/mold-3.2.0-x86_64-linux.tar.gz /tmp/mold-x86_64.tar.gz
ADD --checksum=sha256:70a69c4df91862fc9eb56d0c154f1cc067cf4762510e1444092d7cdaa6ddcd1a https://github.com/rui314/mold/releases/download/v3.2.0/mold-3.2.0-aarch64-linux.tar.gz /tmp/mold-aarch64.tar.gz

RUN tar --extract --gzip --no-same-owner --strip-components 1 \
        --directory /usr/local \
        --file "/tmp/mold-$(uname --machine).tar.gz" \
    && rm /tmp/mold-*.tar.gz
