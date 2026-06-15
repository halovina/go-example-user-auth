# Build stage
FROM golang:1.21-alpine AS builder

WORKDIR /app

# Install git and certificates
RUN apk add --no-cache git ca-certificates

# Copy dependency files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=0 GOOS=linux go build -o main ./cmd/api/main.go

# Production stage
FROM alpine:latest

WORKDIR /app

RUN apk add --no-cache ca-certificates tzdata

# Copy built binary from builder
COPY --from=builder /app/main .
COPY --from=builder /app/.env .
# Copy static web assets if they exist
COPY --from=builder /app/web ./web

EXPOSE 8080

CMD ["./main"]
