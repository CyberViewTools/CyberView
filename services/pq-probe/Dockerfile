# CyberView post-quantum probe (services/pq-probe) for Google Cloud Run. Built and deployed by .github/workflows/pq-probe.yml.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/cyberview-pq-probe /probe
USER nonroot
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/probe"]
