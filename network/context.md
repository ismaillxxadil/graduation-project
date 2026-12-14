# Enterprise network lab context

## Purpose

This lab models a small enterprise network with segmented user, server,
database, and IoT VLANs. It uses Containerlab, Docker, Open vSwitch (OVS),
FRRouting, Zeek, Nginx, Node.js, PostgreSQL, OpenSSH, and Samba.

## Topology

```text
                         +-- VLAN 10 -- PC1, PC2
                         |
R1 (FRR router) ---------+-- VLAN 20 -- WEB1
                         +-- VLAN 25 -- APP1
                         +-- VLAN 35 -- SRV1, FILES1
                         |
                         +-- VLAN 30 -- DB1
                         |
                         +-- VLAN 40 -- IOT1, IOT2

SW1 mirror --> PROBE2 (user-side traffic)
SW2 mirror --> PROBE1 (server/database/IoT-side traffic)
```

R1 routes between VLAN 10, VLAN 20, and VLAN 30. VLAN 40 is intentionally
isolated: IoT clients receive DHCP addresses but no default gateway.

## Nodes and addresses

The server versions are pinned and deliberately outdated (table below). `inventory.py` reads them from the running lab.

| Node | Image/service | Interface/address | Purpose |
| --- | --- | --- | --- |
| `r1` | `quay.io/frrouting/frr:10.7.1` | `eth1`: 10.10.10.1, `eth2`: 10.10.20.1, `eth3`: 10.10.30.1, `eth4`: 10.10.25.1, `eth5`: 10.10.35.1 | Inter-VLAN router |
| `pc1` | `enterprise-node:2.0` (Alpine 3.16, OpenSSH 9.0p1 client, smbclient 4.15.13) | DHCP on VLAN 10 | User workstation |
| `pc2` | `alpine:3.21.3` | DHCP on VLAN 10 | User workstation |
| `srv1` | `enterprise-node:2.0` + OpenSSH 9.0p1 | 10.10.35.10 | SSH server |
| `web1` | `enterprise-web:3.0` + nginx 1.20.0 | 10.10.20.20 | Frontend and reverse proxy |
| `app1` | `enterprise-app:2.0` + Node.js 18.18.2, Express 4.17.1 | 10.10.25.30:3000 | Application API |
| `files1` | `enterprise-node:2.0` + Samba 4.15.13 | 10.10.35.40 | Windows-compatible SMB file server |
| `db1` | `postgres:15.4-alpine` | 10.10.30.10:5432 | PostgreSQL database |
| `dhcp1` | `enterprise-node:2.0` + dnsmasq 2.86 | 10.10.10.2, 10.10.20.2, 10.10.40.2 | DHCP and DNS |
| `iot1` | `alpine:3.21.3` | DHCP on VLAN 40 | Quiet IoT endpoint |
| `iot2` | `alpine:3.21.3` | DHCP on VLAN 40 | Quiet IoT endpoint |
| `probe1` | `zeek/zeek:9.0.2` | Passive `eth1` on SW2 mirror | Server-side monitoring |
| `probe2` | `zeek/zeek:9.0.2` | Passive `eth1` on SW1 mirror | User-side monitoring |

## VLANs and OVS ports

| VLAN | Network | OVS ports | Members |
| --- | --- | --- | --- |
| 10 | 10.10.10.0/24 | `sw1`: `ovsp1`-`ovsp4` | R1, PC1, PC2, DHCP1 |
| 20 | 10.10.20.0/24 | `sw2`: `ovs2p1`, `ovs2p3`, `ovs2p7` | R1, WEB1, DHCP1 |
| 25 | 10.10.25.0/24 | `sw2`: `ovs2p6`, `ovs2p12` | R1, APP1 |
| 30 | 10.10.30.0/24 | `sw2`: `ovs2p4`, `ovs2p5` | R1, DB1 |
| 35 | 10.10.35.0/24 | `sw2`: `ovs2p2`, `ovs2p11`, `ovs2p13` | R1, SRV1, FILES1 |
| 40 | 10.10.40.0/24 | `sw2`: `ovs2p8`-`ovs2p10` | IOT1, IOT2, DHCP1 |

`ovs2p_probe` and `ovsp_probe` are mirror output ports and must not be given
an access VLAN tag.

## DHCP and DNS

`dhcp1` runs dnsmasq with these pools:

- VLAN 10: `10.10.10.100-10.10.10.150`, gateway `10.10.10.1`, DNS `10.10.10.2`
- VLAN 20: `10.10.20.100-10.10.20.150`, gateway `10.10.20.1`
- VLAN 40: `10.10.40.100-10.10.40.150`, no gateway

Internal DNS records (each name also answers as `<name>.enterprise.local`):

```text
web1, frontend.enterprise.local -> 10.10.20.20
app1, app.enterprise.local      -> 10.10.25.30
db1,  db.enterprise.local       -> 10.10.30.10
srv1 -> 10.10.35.10   files1 -> 10.10.35.40   dhcp1 -> 10.10.10.2
pc1, pc2, iot1, iot2            -> their DHCP lease (udhcpc sends -x hostname)
```

dnsmasq runs with `--no-resolv --no-hosts`: it answers only lab names and never
forwards to Docker's resolver, so no name resolves to a management address.

PC1 and PC2 explicitly use `10.10.10.2` because Docker initially supplies
`127.0.0.11` in `/etc/resolv.conf`.

## Application and enterprise services

- `frontend.enterprise.local` serves the Nginx frontend and proxies `/api/`.
- `app.enterprise.local:3000` exposes the Node.js API.
- The API uses PostgreSQL at `10.10.30.10`.
- `srv1` accepts SSH as `labuser` with password `labpassword`.
- `files1` provides an anonymous read/write SMB share at `\\files1\shared`.
  Its lab IP is `10.10.35.40`; use `//10.10.35.40/shared` from SMB clients.

## Start and rebuild

Build local images when needed:

```bash
docker build -t enterprise-node:2.0 ./node
docker build -t enterprise-r1:1.0 ./r1
docker build -t enterprise-web:3.0 ./web1
docker build -t enterprise-app:2.0 ./app1
```

Start the complete lab, apply VLANs, and recreate both mirrors:

```bash
./start-lab.sh
```

The first deployment can take longer while Docker pulls pinned images and
Alpine installs service packages.

## Verification commands

List containers:

```bash
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' --filter label=containerlab=enterprise
```

Check client addresses and routes:

```bash
docker exec pc1 ip -4 addr show eth1
docker exec pc2 ip -4 addr show eth1
docker exec iot1 ip -4 addr show eth1
docker exec iot2 ip -4 addr show eth1
docker exec pc1 ip route
```

Check DNS:

```bash
docker exec pc1 nslookup frontend.enterprise.local
docker exec pc1 nslookup app.enterprise.local
docker exec pc1 nslookup db.enterprise.local
```

Test the application chain:

```bash
docker exec pc1 wget -T 5 -qO- http://frontend.enterprise.local/
docker exec pc1 wget -T 5 -qO- \
  'http://frontend.enterprise.local/api/users/search?name=appuser'
```

Test SSH:

```bash
docker exec -it pc1 ssh labuser@10.10.35.10
```

Test the Samba server:

```bash
docker exec pc1 apk add --no-cache samba-client
docker exec pc1 smbclient -N //10.10.35.40/shared -c 'ls'
```

Inspect Samba logs and processes:

```bash
docker exec files1 ps
docker logs files1
```

Capture user-side traffic on probe2:

```bash
docker exec probe2 tcpdump -ni eth1 -c 10
docker exec pc1 ping -c 3 10.10.10.1
```

Capture server-side traffic on probe1:

```bash
docker exec probe1 tcpdump -ni eth1 -c 10
docker exec pc1 wget -T 5 -qO- http://frontend.enterprise.local/
```

Inspect both OVS mirrors:

```bash
sudo ovs-vsctl list mirror
sudo ovs-vsctl --columns=name,ports,mirrors list bridge sw1
sudo ovs-vsctl --columns=name,ports,mirrors list bridge sw2
```

Inspect Zeek logs:

```bash
ls -lh probe-logs/
ls -lh probe2-logs/
```

## Troubleshooting

If a client has no address, inspect its DHCP log:

```bash
docker exec pc1 cat /var/log/udhcpc.log
docker exec iot1 cat /var/log/udhcpc.log
```

If DNS fails, verify the resolver and query the lab DNS directly:

```bash
docker exec pc1 cat /etc/resolv.conf
docker exec pc1 nslookup app.enterprise.local 10.10.10.2
```

If a mirror is empty, start tcpdump before generating traffic and verify the
mirror objects. Capture on `probe1:eth1` or `probe2:eth1`, not only on the
host-side OVS port.
