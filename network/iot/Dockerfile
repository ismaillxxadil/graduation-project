# IoT devices iot1 and iot2: Alpine 3.21 with the two daemons that make real smart devices visible
# without any client talking to them: avahi (mDNS, announces <host>.local) and miniupnpd (UPnP/SSDP,
# multicasts NOTIFY with its SERVER string). Exact versions, so the CVE ground truth stays fixed.
FROM alpine:3.21.3
RUN apk add --no-cache avahi=0.8-r19 miniupnpd=2.3.7-r0 miniupnpd-iptables=2.3.7-r0 \
 && rm -f /etc/avahi/services/*.service
# The default service files announce ssh/sftp, which these devices do not run.
COPY avahi-daemon.conf /etc/avahi/avahi-daemon.conf
COPY miniupnpd.conf /etc/miniupnpd/miniupnpd.conf
COPY start-iot.sh /start-iot.sh
