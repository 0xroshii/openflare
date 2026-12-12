FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release --workspace

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/openflare-node /usr/local/bin/openflare-node
COPY --from=builder /src/target/release/openflare /usr/local/bin/openflare

EXPOSE 8080
ENTRYPOINT ["openflare-node"]
