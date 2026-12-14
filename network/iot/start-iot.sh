#!/bin/sh
# Start the announcing daemons once DHCP has given eth1 an address (miniupnpd needs one to bind).
for _ in $(seq 30); do
    ip -4 addr show dev eth1 | grep -q inet && break
    sleep 1
done
avahi-daemon -D --no-drop-root
# A real device keeps its UPnP uuid across restarts: make it once per container.
[ -s /etc/miniupnpd/uuid ] || cat /proc/sys/kernel/random/uuid >/etc/miniupnpd/uuid
miniupnpd -f /etc/miniupnpd/miniupnpd.conf -u "$(cat /etc/miniupnpd/uuid)"
