# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY test/issuer/ test/issuer/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ \
    ./cmd/aegisvlt ./cmd/aegisvlt-server ./test/issuer

# The server: no shell, no package manager, not root.
FROM gcr.io/distroless/static-debian13:nonroot AS server
COPY --from=build /out/aegisvlt-server /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/aegisvlt-server"]
CMD ["serve"]

# For the demo only: an OIDC issuer that signs anything for anyone.
FROM gcr.io/distroless/static-debian13:nonroot AS issuer
COPY --from=build /out/issuer /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/issuer"]

# For the demo only: both programs with a shell, curl and psql.
FROM alpine:3.24 AS demo
RUN apk add --no-cache curl postgresql17-client \
    && install -d -o 65532 -g 65532 -m 0700 /keys
COPY --from=build /out/aegisvlt /out/aegisvlt-server /usr/local/bin/
COPY deploy/demo/demo.sh /usr/local/bin/
USER 65532:65532
CMD ["demo.sh"]
