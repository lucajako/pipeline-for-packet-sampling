#!/bin/bash
set -euo pipefail

IFACE=${1:?Usage: sudo ./backup_testbed.sh <iface>}
STATE_DIR=${2:-default_state_${IFACE}}

if [ -d "$STATE_DIR" ]; then
  echo "State directory already exists: $STATE_DIR"
  echo "Not overwriting it."
  exit 1
fi

mkdir -p "$STATE_DIR"

echo "$IFACE" > "$STATE_DIR/iface.txt"

echo "[1] Saving irqbalance state"

if systemctl is-active --quiet irqbalance 2>/dev/null; then
  echo "active" > "$STATE_DIR/irqbalance_active.txt"
else
  echo "inactive" > "$STATE_DIR/irqbalance_active.txt"
fi

if systemctl is-enabled --quiet irqbalance 2>/dev/null; then
  echo "enabled" > "$STATE_DIR/irqbalance_enabled.txt"
else
  echo "disabled" > "$STATE_DIR/irqbalance_enabled.txt"
fi

echo "[2] Saving ethtool channels/offloads"

ethtool -l "$IFACE" > "$STATE_DIR/ethtool_channels.txt" 2>/dev/null || true
ethtool -k "$IFACE" > "$STATE_DIR/ethtool_offloads.txt" 2>/dev/null || true

ethtool -l "$IFACE" 2>/dev/null | awk '
/Current hardware settings:/ {cur=1; next}
cur && /^RX:/ {print "RX=" $2}
cur && /^TX:/ {print "TX=" $2}
cur && /^Other:/ {print "OTHER=" $2}
cur && /^Combined:/ {print "COMBINED=" $2}
' > "$STATE_DIR/channels.env" || true

ethtool -k "$IFACE" 2>/dev/null | awk -F: '
/tcp-segmentation-offload:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "TSO=" a[1]
}
/generic-segmentation-offload:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "GSO=" a[1]
}
/generic-receive-offload:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "GRO=" a[1]
}
/large-receive-offload:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "LRO=" a[1]
}
/rx-checksumming:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "RX=" a[1]
}
/tx-checksumming:/ {
  gsub(/^[ \t]+/, "", $2); split($2,a," "); print "TX=" a[1]
}
' > "$STATE_DIR/offloads.env" || true

echo "[3] Saving RPS/RFS/XPS"

: > "$STATE_DIR/queue_values.txt"

for f in /sys/class/net/"$IFACE"/queues/rx-*/rps_cpus \
         /sys/class/net/"$IFACE"/queues/rx-*/rps_flow_cnt \
         /sys/class/net/"$IFACE"/queues/tx-*/xps_cpus; do
  [ -e "$f" ] && echo "$f|$(cat "$f")" >> "$STATE_DIR/queue_values.txt"
done

echo "[4] Saving IRQ affinity"

IRQS=""

if [ -d /sys/class/net/"$IFACE"/device/msi_irqs ]; then
  IRQS=$(ls /sys/class/net/"$IFACE"/device/msi_irqs 2>/dev/null || true)
fi

if [ -z "$IRQS" ]; then
  IRQS=$(grep -i "$IFACE" /proc/interrupts | cut -d: -f1 | tr -d ' ' || true)
fi

echo "$IRQS" > "$STATE_DIR/irqs.txt"

: > "$STATE_DIR/irq_affinity.txt"

for irq in $IRQS; do
  if [ -e /proc/irq/"$irq"/smp_affinity_list ]; then
    echo "$irq|$(cat /proc/irq/"$irq"/smp_affinity_list)" >> "$STATE_DIR/irq_affinity.txt"
  fi
done

echo
echo "[5] Saving CPU frequency/governor state"

echo "cpu,governor,current_khz,min_khz,max_khz,driver" > "$STATE_DIR/cpu_frequency_default.csv"

for cpu in /sys/devices/system/cpu/cpu[0-9]*; do
  cpu_id=$(basename "$cpu" | sed 's/cpu//')

  if [ -d "$cpu/cpufreq" ]; then
    governor=$(cat "$cpu/cpufreq/scaling_governor" 2>/dev/null || echo "NA")
    current_khz=$(cat "$cpu/cpufreq/scaling_cur_freq" 2>/dev/null || echo "NA")
    min_khz=$(cat "$cpu/cpufreq/scaling_min_freq" 2>/dev/null || echo "NA")
    max_khz=$(cat "$cpu/cpufreq/scaling_max_freq" 2>/dev/null || echo "NA")
    driver=$(cat "$cpu/cpufreq/scaling_driver" 2>/dev/null || echo "NA")

    echo "$cpu_id,$governor,$current_khz,$min_khz,$max_khz,$driver" >> "$STATE_DIR/cpu_frequency_default.csv"
  fi
done

echo
echo "[6] Saving current interrupt snapshot"

grep -i "$IFACE" /proc/interrupts > "$STATE_DIR/interrupts.txt" 2>/dev/null || true

echo "Default state saved in: $STATE_DIR"