FROM golang:1.26.11-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/scim-apiserver ./cmd/scim-apiserver

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/scim-apiserver /scim-apiserver
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/scim-apiserver"]
