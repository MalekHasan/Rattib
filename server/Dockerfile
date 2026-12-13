# Container with the prebuilt static binary (put rattib-server-linux next to this file).
#   docker build -t rattib-server .
#   docker run -d --name rattib --restart unless-stopped \
#     -p 21116:21116/udp -p 21117:21117/tcp -v rattib-data:/data \
#     -e RATTIB_PUBLIC=203.0.113.7 rattib-server
#   docker logs rattib        # shows the server code
FROM alpine:3
RUN apk add --no-cache ca-certificates
COPY rattib-server-linux /usr/local/bin/rattib-server
ENV RATTIB_DATA=/data
VOLUME /data
EXPOSE 21116/udp 21117/tcp 443/tcp 7842/udp
ENTRYPOINT ["/usr/local/bin/rattib-server"]
