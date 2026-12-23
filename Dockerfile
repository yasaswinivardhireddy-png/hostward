FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /hostward ./cmd/hostward

FROM gcr.io/distroless/static-debian12
COPY --from=build /hostward /hostward
ENTRYPOINT ["/hostward"]
