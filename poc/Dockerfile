FROM debian:trixie

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends uftp python3 \
 && rm -rf /var/lib/apt/lists/*

COPY target-init.sh /usr/local/bin/target-init.sh
RUN chmod +x /usr/local/bin/target-init.sh

EXPOSE 1044/udp
CMD ["/usr/local/bin/target-init.sh"]
