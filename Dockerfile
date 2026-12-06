# syntax=docker/dockerfile:1
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /kexray ./cmd/kexray

FROM gcr.io/distroless/static-debian12
COPY --from=build /kexray /kexray
EXPOSE 9090
ENTRYPOINT ["/kexray"]
CMD ["capture"]
