FROM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
COPY go.mod go.sum *.go /src/tinfoil-egress-sidecar/
COPY internal/ /src/tinfoil-egress-sidecar/internal/
WORKDIR /src/tinfoil-egress-sidecar
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o /tinfoil-egress-sidecar .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:1b7b9f0f0e0a1d2155f531db587cc48ec26aaf97ab64364225f5bf18a054e66a
COPY --from=build /tinfoil-egress-sidecar /tinfoil-egress-sidecar
EXPOSE 3128
ENTRYPOINT ["/tinfoil-egress-sidecar"]
