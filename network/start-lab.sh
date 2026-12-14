#!/bin/bash

set -e

echo "=== 0. Creating bind folders ==="
mkdir -p probe-logs probe2-logs db1/pg15

echo "=== 0b. Building local images (cached after the first run) ==="
docker build -q -t enterprise-node:2.0 ./node
docker build -q -t enterprise-r1:1.0 ./r1
docker build -q -t enterprise-web:3.0 ./web1
docker build -q -t enterprise-app:2.0 ./app1
docker build -q -t enterprise-iot:1.0 ./iot

echo "=== 1. Rebuilding Containerlab ==="
sudo containerlab destroy -t enterprise.clab.yml -c
sudo containerlab deploy -t enterprise.clab.yml

echo "=== 2. Applying VLAN Configuration ==="
bash config/vlan-config.sh

echo "=== 3. Configuring OVS SPAN Mirror ==="
sudo ovs-vsctl clear bridge sw2 mirrors
sudo ovs-vsctl -- --id=@p get port ovs2p_probe \
  -- --id=@m create mirror name=span select-all=true output-port=@p \
  -- set bridge sw2 mirrors=@m
sudo ovs-vsctl clear bridge sw1 mirrors
sudo ovs-vsctl -- --id=@p get port ovsp_probe \
  -- --id=@m create mirror name=span-sw1 select-all=true output-port=@p \
  -- set bridge sw1 mirrors=@m
  
echo "=== Lab deployed. Run: bash verify-lab.sh ==="
