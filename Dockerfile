# syntax=docker/dockerfile:1

# Dependencies (icu_*/idna via reqwest) need rustc >= 1.86
FROM rust:1.86-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /app/target/release/slpserver /usr/local/bin/slpserver
COPY users.json users_schema.json ./
EXPOSE 11451/udp 11451/tcp
ENTRYPOINT ["slpserver"]
CMD ["--port", "11451"]
