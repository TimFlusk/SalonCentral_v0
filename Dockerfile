# Build: cargo-chef-compatible multi-stage image (tech spec §8.7: pinned base, no secrets baked in).
FROM rust:1.99-bookworm AS chef
RUN cargo install cargo-chef --locked
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# sqlx uses runtime-checked queries in this crate, so no live DB is needed at build time.
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY butter_pop_agents/specs/content-manifest.schema.json ./butter_pop_agents/specs/content-manifest.schema.json
RUN cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/salon_central_v0 /usr/local/bin/salon_central
RUN useradd -r -u 10001 salon && mkdir -p /app/data && chown salon /app/data
USER salon
ENV DATA_DIR=/app/data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/salon_central"]
