FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        python3 \
        sudo \
        findutils \
    && rm -rf /var/lib/apt/lists/*

COPY docker/coreburnd.c /opt/coreburnd.c
# Legendary tier: NX + canary + PIE + full RELRO. Full RELRO locks
# the GOT; the write primitive here never aims at it, so it holds no
# matter what -- the real target is an ordinary writable .data
# function pointer RELRO was never meant to cover.
RUN gcc -O0 -fstack-protector-all -pie -fPIE -Wl,-z,relro -Wl,-z,now \
        -o /opt/coreburnd /opt/coreburnd.c -lssl -lcrypto \
    && rm /opt/coreburnd.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7607 7707

ENTRYPOINT ["/opt/entrypoint.sh"]
