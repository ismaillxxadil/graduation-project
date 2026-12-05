# Legacy Alpine fleet for dhcp1, pc1, srv1 and files1: an unmaintained, end-of-life base (Alpine 3.16,
# EOL 2024-05-23) with exact package versions, so every build is identical and the CVE ground truth
# (VULNERABLE-SERVICES.md) stays true. Packages are installed at build time: the lab needs no internet.
FROM alpine:3.16.9
RUN apk add --no-cache \
      dnsmasq=2.86-r4 \
      openssh=9.0_p1-r6 openssh-server=9.0_p1-r6 openssh-client-default=9.0_p1-r6 \
      samba=4.15.13-r0 samba-server=4.15.13-r0 samba-client=4.15.13-r0
