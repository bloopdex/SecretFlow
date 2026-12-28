# syntax=docker/dockerfile:1
# GuardChange server image (docs/deployment.md). The runtime image has no shell and runs as the distroless `nonroot`
# user (65532). Volumes: /data for the database, /keys for the master key. Keep them on separate storage, and never
# copy the key volume into the data volume's backups.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p guardchange \
 && mkdir -p /out/data /out/keys \
 && cp target/release/guardchange /out/

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/guardchange /usr/local/bin/guardchange
COPY --from=build --chown=nonroot:nonroot --chmod=0700 /out/data /data
COPY --from=build --chown=nonroot:nonroot --chmod=0700 /out/keys /keys
# The server refuses plain HTTP off loopback: mount a certificate and set GUARDCHANGE_TLS_CERT/KEY, or put a
# TLS-terminating proxy in front and set GUARDCHANGE_BEHIND_TLS_PROXY=true.
ENV GUARDCHANGE_DATA_DIR=/data \
    GUARDCHANGE_MASTER_KEY_FILE=/keys/master.key \
    GUARDCHANGE_LISTEN=0.0.0.0:8200
USER nonroot
VOLUME ["/data", "/keys"]
EXPOSE 8200
ENTRYPOINT ["/usr/local/bin/guardchange"]
CMD ["server", "run"]
