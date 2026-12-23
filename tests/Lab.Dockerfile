FROM alpine:3.25
RUN apk add --no-cache git git-daemon python3 openssl github-cli && test -x "$(git --exec-path)/git-http-backend"
