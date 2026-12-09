# PassZit server as a container image. It is built from the signed server
# package of a release (the same files as the appliance and the Linux
# packages):
#
#   docker build --build-arg VERSION=0.9.10 -t passzit:0.9.10 .
#
# with passzit-server_<VERSION>_amd64.deb in this folder. The image holds only
# the server (a static program), the MaxZit Launcher for download, CA
# certificates and time zones - no shell or system tools - and runs as the
# unprivileged user 10001. The base images are pinned by digest; Dependabot
# proposes new digests.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS package
ARG VERSION
COPY passzit-server_${VERSION}_amd64.deb /tmp/server.deb
RUN dpkg-deb -x /tmp/server.deb /pkg \
 && install -d -m 0700 -o 10001 -g 10001 /pkg/var/lib/passzit

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION
LABEL org.opencontainers.image.title="PassZit" \
      org.opencontainers.image.description="PassZit server: self-hosted, end-to-end encrypted password manager for people and teams" \
      org.opencontainers.image.source="https://github.com/Max-Zit/passzit" \
      org.opencontainers.image.vendor="MaxZit" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=package /pkg/usr/bin/passzit-server /usr/bin/passzit-server
COPY --from=package /pkg/usr/share/passzit/downloads /usr/share/passzit/downloads
COPY --from=package /pkg/usr/share/doc/passzit-server /usr/share/doc/passzit-server
COPY SOURCE-CODE.txt /usr/share/doc/passzit-server/SOURCE-CODE.txt
COPY --from=package --chown=10001:10001 /pkg/var/lib/passzit /var/lib/passzit
ENV PASSZIT_CONTAINER=docker \
    PASSZIT_DATA=/var/lib/passzit \
    HOME=/var/lib/passzit
USER 10001:10001
WORKDIR /var/lib/passzit
VOLUME /var/lib/passzit
# 8443: the web vault, the console and the API of the browser extensions.
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s \
  CMD ["/usr/bin/passzit-server", "-healthcheck"]
ENTRYPOINT ["/usr/bin/passzit-server"]
