FROM golang:1.27.3-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /link-tracker .

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /link-tracker /usr/local/bin/link-tracker

RUN addgroup -g 65532 linktracker && \
	adduser -D -H -u 65532 -G linktracker linktracker

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/link-tracker"]
