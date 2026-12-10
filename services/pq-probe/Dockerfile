# CyberView post-quantum probe (services/pq-probe) for Google Cloud Run. Built and deployed by .github/workflows/pq-probe.yml,
# from the repository root (docker build -f services/pq-probe/Dockerfile .) so the shared library crates/pq-core is in reach.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY crates/pq-core ./crates/pq-core
COPY services/pq-probe/Cargo.toml services/pq-probe/Cargo.lock ./services/pq-probe/
COPY services/pq-probe/src ./services/pq-probe/src
WORKDIR /src/services/pq-probe
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/services/pq-probe/target/release/cyberview-pq-probe /probe
USER nonroot
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/probe"]
