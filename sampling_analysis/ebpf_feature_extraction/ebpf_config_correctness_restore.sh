#!/bin/bash
# Script to restore previous RSS configuration

set -e

IFACE="enp2s0f0np0"
ORIG_COMBINED=12

echo "Restoring RSS combined queues to 12"
sudo ethtool -L $IFACE combined $ORIG_COMBINED

echo "Restoring the parameters of the NIC to on"
sudo ethtool -K $IFACE gro on gso on tso on rx on tx on

echo "Restoration complete. Current settings:"
ethtool -l $IFACE
ethtool -k $IFACE

for i in $(seq 0 11);
do
	echo powersave | sudo tee /sys/devices/system/cpu/cpu$i/cpufreq/scaling_governor
done

sudo ip link set $IFACE promisc off

echo "Machine restored."