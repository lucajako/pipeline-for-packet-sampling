#!/bin/bash
set -euo pipefail

IFACE=${1:?Usage: sudo ./revert_single_core.sh <iface>}
STATE_DIR=${2:-default_state_${IFACE}}

if [ ! -d "$STATE_DIR" ]; then
  echo "Default state directory not found: $STATE_DIR"
  exit 1
fi

echo "Restoring default state for $IFACE from $STATE_DIR"

echo
echo "[1] Restore NIC channels"

if [ -f "$STATE_DIR/channels.env" ]; then
  # shellcheck disable=SC1090
  source "$STATE_DIR/channels.env"

  COMBINED=${COMBINED:-}
  RX=${RX:-}
  TX=${TX:-}

  if [ -n "$COMBINED" ] && [ "$COMBINED" != "n/a" ] && [ "$COMBINED" != "0" ]; then
    ethtool -L "$IFACE" combined "$COMBINED" 2>/dev/null || true
    echo "Restored combined queues: $COMBINED"
  elif [ -n "$RX" ] && [ -n "$TX" ]; then
    ethtool -L "$IFACE" rx "$RX" tx "$TX" 2>/dev/null || true
    echo "Restored RX/TX queues: RX=$RX TX=$TX"
  else
    echo "No valid channel information found."
  fi
fi

echo
echo "[2] Restore offloads"

if [ -f "$STATE_DIR/offloads.env" ]; then
  # shellcheck disable=SC1090
  source "$STATE_DIR/offloads.env"

  TSO=${TSO:-}
  GSO=${GSO:-}
  GRO=${GRO:-}
  LRO=${LRO:-}
  RX=${RX:-}
  TX=${TX:-}

  [ -n "$TSO" ] && ethtool -K "$IFACE" tso "$TSO" 2>/dev/null || true
  [ -n "$GSO" ] && ethtool -K "$IFACE" gso "$GSO" 2>/dev/null || true
  [ -n "$GRO" ] && ethtool -K "$IFACE" gro "$GRO" 2>/dev/null || true
  [ -n "$LRO" ] && ethtool -K "$IFACE" lro "$LRO" 2>/dev/null || true
  [ -n "$RX" ] && ethtool -K "$IFACE" rx "$RX" 2>/dev/null || true
  [ -n "$TX" ] && ethtool -K "$IFACE" tx "$TX" 2>/dev/null || true

  echo "Restored offload settings."
fi

echo
echo "[3] Restore RPS/RFS/XPS"

if [ -f "$STATE_DIR/queue_values.txt" ]; then
  while IFS='|' read -r path value; do
    if [ -n "$path" ] && [ -e "$path" ]; then
      echo "$value" > "$path" 2>/dev/null || true
      echo "Restored $path=$value"
    fi
  done < "$STATE_DIR/queue_values.txt"
fi

echo
echo "[4] Restore IRQ affinities"

if [ -f "$STATE_DIR/irq_affinity.txt" ]; then
  while IFS='|' read -r irq affinity; do
    if [ -n "$irq" ] && [ -e /proc/irq/"$irq"/smp_affinity_list ]; then
      echo "$affinity" > /proc/irq/"$irq"/smp_affinity_list 2>/dev/null || true
      echo "Restored IRQ $irq affinity to $affinity"
    fi
  done < "$STATE_DIR/irq_affinity.txt"
fi

echo
echo "[5] Restore irqbalance state"

if [ -f "$STATE_DIR/irqbalance_enabled.txt" ]; then
  IRQBALANCE_ENABLED=$(cat "$STATE_DIR/irqbalance_enabled.txt")

  if [ "$IRQBALANCE_ENABLED" = "enabled" ]; then
    systemctl enable irqbalance 2>/dev/null || true
  else
    systemctl disable irqbalance 2>/dev/null || true
  fi
fi

if [ -f "$STATE_DIR/irqbalance_active.txt" ]; then
  IRQBALANCE_ACTIVE=$(cat "$STATE_DIR/irqbalance_active.txt")

  if [ "$IRQBALANCE_ACTIVE" = "active" ]; then
    systemctl start irqbalance 2>/dev/null || true
    echo "irqbalance restored to active."
  else
    systemctl stop irqbalance 2>/dev/null || true
    echo "irqbalance restored to inactive."
  fi
fi

echo
echo "[6] Restore CPU governor/frequency policy state"

if [ -f "$STATE_DIR/cpu_frequency_default.csv" ]; then
  tail -n +2 "$STATE_DIR/cpu_frequency_default.csv" | while IFS=',' read -r cpu_id governor min_khz max_khz driver; do
    cpu_path="/sys/devices/system/cpu/cpu${cpu_id}/cpufreq"

    if [ ! -d "$cpu_path" ]; then
      echo "CPU $cpu_id has no cpufreq directory, skipping."
      continue
    fi

    echo "Restoring CPU $cpu_id: governor=$governor min=$min_khz max=$max_khz driver=$driver"

    # Restore min/max carefully.
    # Some kernels reject setting min above current max or max below current min.
    #current_min=$(cat "$cpu_path/scaling_min_freq" 2>/dev/null || echo "")
    #current_max=$(cat "$cpu_path/scaling_max_freq" 2>/dev/null || echo "")

    #if [ "$min_khz" != "NA" ] && [ "$max_khz" != "NA" ]; then
    #  if [ "$min_khz" -le "$max_khz" ]; then
    #    echo "$max_khz" > "$cpu_path/scaling_max_freq" 2>/dev/null || true
    #    echo "$min_khz" > "$cpu_path/scaling_min_freq" 2>/dev/null || true
    #  fi
    #fi

    if [ "$governor" != "NA" ] && [ -w "$cpu_path/scaling_governor" ]; then
      echo "$governor" > "$cpu_path/scaling_governor" 2>/dev/null || true
    fi
  done
else
  echo "No cpu_governor_default.csv found."
fi

echo
echo "[7] Verification"

echo
echo "Channels:"
ethtool -l "$IFACE" 2>/dev/null || true

echo
echo "Offloads:"
ethtool -k "$IFACE" 2>/dev/null | egrep 'tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload' || true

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
if [ -f "$STATE_DIR/irqs.txt" ]; then
  for irq in $(cat "$STATE_DIR/irqs.txt"); do
    if [ -e /proc/irq/"$irq"/smp_affinity_list ]; then
      echo "IRQ $irq: $(cat /proc/irq/"$irq"/smp_affinity_list)"
    fi
  done
fi

echo
echo "CPU governor/frequency state:"
for cpu_path in /sys/devices/system/cpu/cpu[0-9]*; do
  cpu_id=$(basename "$cpu_path" | sed 's/cpu//')

  if [ -d "$cpu_path/cpufreq" ]; then
    governor=$(cat "$cpu_path/cpufreq/scaling_governor" 2>/dev/null || echo "NA")
    cur_khz=$(cat "$cpu_path/cpufreq/scaling_cur_freq" 2>/dev/null || echo "NA")
    min_khz=$(cat "$cpu_path/cpufreq/scaling_min_freq" 2>/dev/null || echo "NA")
    max_khz=$(cat "$cpu_path/cpufreq/scaling_max_freq" 2>/dev/null || echo "NA")
    driver=$(cat "$cpu_path/cpufreq/scaling_driver" 2>/dev/null || echo "NA")

    echo "cpu$cpu_id governor=$governor current_kHz=$cur_khz min_kHz=$min_khz max_kHz=$max_khz driver=$driver"
  fi
done

echo
echo "Done."
