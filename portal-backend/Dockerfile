# syntax=docker/dockerfile:1

# --- Build stage ---
FROM golang:1.26.2-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server
# kube-vdi-agent isn't baked into the guest VM disk image yet (Epic 3), so
# session_controller.go's cloud-init fetches it over HTTP on first boot.
# Bundling it here lets the backend serve it itself via HandleAgentBinaryDownload,
# no separate download service or NetworkPolicy needed.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kube-vdi-agent ./cmd/kube-vdi-agent

# --- Runtime stage ---
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

WORKDIR /

COPY --from=builder /out/server /server
COPY --from=builder /out/kube-vdi-agent /agent-binaries/kube-vdi-agent

USER nonroot:nonroot

EXPOSE 8080

ENTRYPOINT ["/server"]
