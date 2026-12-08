FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY *.go ./

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/deco-stats .

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/deco-stats /deco-stats

USER 65534:65534
EXPOSE 8080

ENTRYPOINT ["/deco-stats"]
