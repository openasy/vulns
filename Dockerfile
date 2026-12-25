# syntax=docker/dockerfile:1

# Grype matches SBOMs against vulnerability data. Pinned by digest (ADR 0027); Dependabot proposes updates.
FROM anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 AS grype

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build && install -d -o 65532 -g 65532 /out/data/grype /out/data/tmp

# Node runs the TypeScript sources directly; only production dependencies are copied.
FROM ghcr.io/openasy/base:0.1.0
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV VULNS_DB=/data/vulns.db VULNS_FEED_DIR=/data/grype TMPDIR=/data/tmp
VOLUME /data
EXPOSE 8080
