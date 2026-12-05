# Upstream nginx 1.20.0 (2021-04-20), pinned: an outdated reverse proxy whose "Server: nginx/1.20.0"
# header Zeek sees passively. iproute2 is pinned too (Alpine 3.13, the image's own base).
FROM nginx:1.20.0-alpine

RUN apk add --no-cache iproute2=5.10.0-r1

COPY index.html /usr/share/nginx/html/index.html
COPY nginx.conf /etc/nginx/conf.d/default.conf
