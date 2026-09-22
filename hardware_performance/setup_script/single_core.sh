#!/bin/bash
set -euo pipefail

IFACE=enp2s0f0np0
CPU=3
OFFLOAD_MODE=YES
MASK=$(printf "%x" $(( 1 << $CPU )))

echo "Interface: $IFACE"
echo "CPU:       $CPU (for us add 1)"
echo "Mask:      $MASK"
echo "Offloads:  $OFFLOAD_MODE"

echo "[1] Stop irqbalance"
systemctl stop irqbalance 2>/dev/null || true

echo "[2] Reduce NIC to one queue"
ethtool -L "$IFACE" combined 1 2>/dev/null

echo "[3] Configure offloads"
if [ "$OFFLOAD_MODE" = "NO" ]; then
  ethtool -K "$IFACE" tso off gso off gro off lro off rx off tx off 2>/dev/null || true
else
  echo "Keeping current offload configuration"
fi

echo "[4a] Disable RPS"
for f in /sys/class/net/"$IFACE"/queues/rx-*/rps_cpus; do
  [ -e "$f" ] && echo 0 > "$f"
done

echo "[4b] Disable RFS"
for f in /sys/class/net/"$IFACE"/queues/rx-*/rps_flow_cnt; do
  [ -e "$f" ] && echo 0 > "$f"
done

echo "[5] Restrict XPS to selected CPU"
for f in /sys/class/net/"$IFACE"/queues/tx-*/xps_cpus; do
  [ -e "$f" ] && echo "$MASK" > "$f"
done

echo "[6] Find NIC IRQs"
IRQS=""

if [ -z "$IRQS" ]; then
  PCI_ADDR=$(basename "$(readlink -f /sys/class/net/$IFACE/device)")

  IRQS=$(awk -v pci="$PCI_ADDR" '
    $0 ~ pci {
      irq=$1
      sub(":", "", irq)
      print irq

      if ($0 ~ "fdir-TxRx") {
        exit
      }
    }
  ' /proc/interrupts)
fi


if [ -z "$IRQS" ]; then
  echo "WARNING: no IRQs found for $IFACE. Check /proc/interrupts manually."
else
  echo "IRQs: $IRQS"
fi

echo "[7] Pin NIC IRQs to selected CPU"
for irq in $IRQS; do
  if [ -w /proc/irq/"$irq"/smp_affinity_list ]; then
    echo "$CPU" > /proc/irq/"$irq"/smp_affinity_list
  else
    echo "$MASK" > /proc/irq/"$irq"/smp_affinity
  fi
  echo "Pinned IRQ $irq to CPU $CPU"
done

echo "[8] Performance mode"
echo performance | sudo tee /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor

echo "[9] Verification"
echo "Queues:"
ls -1 /sys/class/net/"$IFACE"/queues/

echo
echo "RPS:"
for f in /sys/class/net/"$IFACE"/queues/rx-*/rps_cpus; do
  [ -e "$f" ] && echo "$f=$(cat "$f")"
done

echo
echo "XPS:"
for f in /sys/class/net/"$IFACE"/queues/tx-*/xps_cpus; do
  [ -e "$f" ] && echo "$f=$(cat "$f")"
done

echo
echo "IRQ affinity:"
for irq in $IRQS; do
  echo -n "IRQ $irq: "
  cat /proc/irq/"$irq"/smp_affinity_list 2>/dev/null || cat /proc/irq/"$irq"/smp_affinity
done

echo
echo "Offloads:"
ethtool -k "$IFACE" | egrep 'tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload' || true

echo "Done."