# Pirate Radio — Multi-Stage Container Image (Default: Anonymous Public Relay)
#
# Build:
#   docker build -t pirate-radio .
#
# Run as an anonymous public P2P transport relay:
#   docker run -d --name pirate-relay -p 9001:9001 -p 3478:3478/udp -v pirate_data:/data pirate-radio
#
# Run as an anonymous public relay + read-only public web portal on port 8080:
#   docker run -d --name pirate-gateway -p 9001:9001 -p 3478:3478/udp -p 8080:8080 -v pirate_data:/data \
#     pirate-radio --public --anonymous --public-gateway --db /data/pirate_node_vault.db

FROM rust:1.85-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /data
COPY --from=builder /src/target/release/pirate-radio /usr/local/bin/pirate-radio
EXPOSE 9001/tcp 3478/udp 8080/tcp
ENTRYPOINT ["/usr/local/bin/pirate-radio"]
CMD ["--public", "--anonymous", "--db", "/data/pirate_node_vault.db"]
