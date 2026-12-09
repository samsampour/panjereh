# Image for the end-to-end tests: Ubuntu with the two cores, the tools the
# daemon uses (ip, nft, iptables) and an SSH server for the server side.
FROM ubuntu:24.04

ARG SINGBOX_VERSION=1.14.8
ARG SINGBOX_SHA256=6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7
ARG XRAY_VERSION=26.11.9
ARG XRAY_SHA256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl wget unzip iproute2 nftables iptables openssh-server procps iputils-ping dnsutils \
    && rm -rf /var/lib/apt/lists/*

RUN set -e; cd /tmp; \
    curl -fsSLo sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-amd64.tar.gz"; \
    echo "${SINGBOX_SHA256}  sb.tgz" | sha256sum -c -; \
    tar xzf sb.tgz; mkdir -p /usr/lib/panjereh; \
    install -m755 "sing-box-${SINGBOX_VERSION}-linux-amd64/sing-box" /usr/lib/panjereh/sing-box; \
    curl -fsSLo xray.zip "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip"; \
    echo "${XRAY_SHA256}  xray.zip" | sha256sum -c -; \
    unzip -q xray.zip xray -d /usr/lib/panjereh; chmod 755 /usr/lib/panjereh/xray; \
    rm -rf /tmp/*

RUN useradd -m -s /bin/bash tester && echo 'tester:secret123' | chpasswd \
    && mkdir -p /run/sshd \
    && printf 'PasswordAuthentication yes\nAllowTcpForwarding yes\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/test.conf
