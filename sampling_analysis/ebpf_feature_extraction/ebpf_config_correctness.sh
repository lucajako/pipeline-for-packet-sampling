#!/bin/bash
# Script to apply system configuration (e.g., reduce RSS queues to 1)

# Exit on error
set -e

# Network interface to modify
IFACE="enp2s0f0np0"

# Directory to save original config
BACKUP_DIR="/tmp/config_backup"
mkdir -p "$BACKUP_DIR"

echo "Backing up current RSS configuration..."
ethtool -l $IFACE > "$BACKUP_DIR/${IFACE}_rss_backup.txt"

echo "Current RSS queue settings:"
ethtool -l $IFACE

echo "Setting combined RSS queues to 1..."
sudo ethtool -L $IFACE combined 1

echo "New RSS queue settings:"
ethtool -l $IFACE

echo "Backing up current parameters..."
ethtool -k $IFACE > "$BACKUP_DIR/${IFACE}_backup.txt"

echo "Setting GRO GSO TSO RX TX off..."
sudo ethtool -K $IFACE gro off gso off tso off rx off tx off

echo "New paramaters settings:"
ethtool -k $IFACE

for i in $(seq 0 11);
do
	echo performance | sudo tee /sys/devices/system/cpu/cpu$i/cpufreq/scaling_governor
done

sudo ip link set enp2s0f0np0 promisc on

echo "Configuration applied successfully."
