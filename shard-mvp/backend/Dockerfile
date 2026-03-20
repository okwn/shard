# Stage 1: Build
FROM golang:1.23-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /app

# Download dependencies first (layer caching)
COPY backend/go.mod backend/go.sum ./backend/
RUN cd backend && go mod download

# Copy source and build
COPY backend/ ./

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /bin/shard-api \
    ./backend/cmd/api

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /bin/shard-seed \
    ./backend/cmd/seed

# Stage 2: Runtime
FROM alpine:3.20

# Install runtime dependencies
RUN apk add --no-cache ca-certificates tzdata wget

# Create non-root user
RUN adduser -D -g '' shard

WORKDIR /app

# Copy binaries from builder
COPY --from=builder /bin/shard-api /usr/local/bin/shard-api
COPY --from=builder /bin/shard-seed /usr/local/bin/shard-seed

USER shard

EXPOSE 8080

# Healthcheck uses wget (already in image)
HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=10s \
    CMD wget -qO- http://localhost:8080/healthz || exit 1

ENTRYPOINT ["shard-api"]
