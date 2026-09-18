#!/bin/bash
set -euo pipefail

IFACE="enp2s0f0np0"
CPU=3
DUR=7200
MAINDIR="./1500_offloads"
#MAINDIR="./1500"
#MAINDIR="./128"
#MAINDIR="./128_offloads"
#OUTDIR="$MAINDIR/raw_iperf3"
#OUTDIR="$MAINDIR/ebpf_header"
#OUTDIR="$MAINDIR/ebpf_fe"
#OUTDIR="$MAINDIR/ebpf_fr"
OUTDIR="$MAINDIR/ebpf_kitsune_2"
ZONE="/sys/class/powercap/intel-rapl:0"
PROG_IDS_CSV=${1:-} # example 13,25,245 in case of more than one eBPF program to track, otherwise 83

export LC_NUMERIC=C

mkdir -p "$OUTDIR"
if [ -f "$OUTDIR/meta.txt" ]; then
    rm "$OUTDIR/meta.txt"
fi

echo "iface=$IFACE" > "$OUTDIR/meta.txt"
echo "cpu=$CPU" >> "$OUTDIR/meta.txt"
echo "duration=$DUR" >> "$OUTDIR/meta.txt"
echo "rapl_zone=$ZONE" >> "$OUTDIR/meta.txt"
echo "prog_ids=$PROG_IDS_CSV" >> "$OUTDIR/meta.txt"
date --iso-8601=seconds >> "$OUTDIR/meta.txt"
uname -a >> "$OUTDIR/meta.txt"

if [ -f "$OUTDIR/cpu_states.csv" ]; then
    rm "$OUTDIR/cpu_states.csv"
    rm "$OUTDIR/net.csv"
    rm "$OUTDIR/power.csv"
    rm "$OUTDIR/temperature.csv"
    rm "$OUTDIR/bpf.csv"
fi

echo "second,timestamp,dt_s,user_pct,nice_pct,system_pct,idle_pct,iowait_pct,irq_pct,softirq_pct,steal_pct,busy_pct" > "$OUTDIR/cpu_states.csv"
echo "second,timestamp,dt_s,rx_packets,rx_bytes,rx_drops,tx_packets,tx_bytes,tx_drops,rx_pps,tx_pps,rx_gbps,tx_gbps" > "$OUTDIR/net.csv"
echo "second,timestamp,dt_s,energy_J,power_W" > "$OUTDIR/power.csv"
echo "second,timestamp,sensor,label,temp_C" > "$OUTDIR/temperature.csv"
echo "second,timestamp,prog_id,delta_run_time_ns,delta_run_cnt,bpf_cpu_pct,avg_ns_per_run" > "$OUTDIR/bpf.csv"

read_cpu_line() {
  grep "^cpu$CPU " /proc/stat
}

read_net_stats() {
  echo "$(cat /sys/class/net/"$IFACE"/statistics/rx_packets) \
$(cat /sys/class/net/"$IFACE"/statistics/rx_bytes) \
$(cat /sys/class/net/"$IFACE"/statistics/rx_dropped) \
$(cat /sys/class/net/"$IFACE"/statistics/tx_packets) \
$(cat /sys/class/net/"$IFACE"/statistics/tx_bytes) \
$(cat /sys/class/net/"$IFACE"/statistics/tx_dropped)"
}

get_bpf_field() {
  local id="$1"
  local key="$2"
  bpftool prog show id "$id" 2>/dev/null | awk -v k="$key" '{
    for (i = 1; i <= NF; i++) {
      if ($i == k) {
        print $(i + 1)
        exit
      }
    }
  }'
}

# Optional external logs from sysstat.
if command -v mpstat >/dev/null 2>&1; then
  LC_ALL=C mpstat -P "$CPU" 1 "$DUR" > "$OUTDIR/mpstat_cpu${CPU}.txt" &
  MPSTAT_PID=$!
else
  MPSTAT_PID=""
fi

if command -v pidstat >/dev/null 2>&1; then
  LC_ALL=C pidstat -h -u -r -w -C "iperf3|python3|ids|bcc|loader|collector" 1 "$DUR" > "$OUTDIR/pidstat.txt" &
  PIDSTAT_PID=$!
else
  PIDSTAT_PID=""
fi

# Optional hardware counters. Comment this out if it is too intrusive.
if command -v perf >/dev/null 2>&1; then
  perf stat -C "$CPU" -I 1000 \
    -e cycles,instructions,context-switches,cache-misses \
    -- sleep "$DUR" 2> "$OUTDIR/perf_cpu${CPU}.txt" &
  PERF_PID=$!
else
  PERF_PID=""
fi

prev_cpu=($(read_cpu_line))
prev_net=($(read_net_stats))
prev_ts=$(date +%s.%N)

RAPL_OK=0
prev_energy_uj=0
max_energy_uj=0

if [ -r "$ZONE/energy_uj" ]; then
  RAPL_OK=1
  prev_energy_uj=$(cat "$ZONE/energy_uj")
  max_energy_uj=$(cat "$ZONE/max_energy_range_uj" 2>/dev/null || echo 0)
fi

IFS=',' read -r -a PROG_IDS <<< "$PROG_IDS_CSV"

declare -A prev_bpf_rt
declare -A prev_bpf_rc

if [ -n "$PROG_IDS_CSV" ]; then
  for id in "${PROG_IDS[@]}"; do
    rt=$(get_bpf_field "$id" run_time_ns || echo 0)
    rc=$(get_bpf_field "$id" run_cnt || echo 0)
    prev_bpf_rt["$id"]=${rt:-0}
    prev_bpf_rc["$id"]=${rc:-0}
  done
fi

for second in $(seq 1 "$DUR"); do
  sleep 0.7

  now_ts=$(date +%s.%N)
  dt_s=$(awk -v n="$now_ts" -v p="$prev_ts" 'BEGIN { printf "%.9f", n - p }')

  now_cpu=($(read_cpu_line))

  d_user=$((now_cpu[1] - prev_cpu[1]))
  d_nice=$((now_cpu[2] - prev_cpu[2]))
  d_system=$((now_cpu[3] - prev_cpu[3]))
  d_idle=$((now_cpu[4] - prev_cpu[4]))
  d_iowait=$((now_cpu[5] - prev_cpu[5]))
  d_irq=$((now_cpu[6] - prev_cpu[6]))
  d_softirq=$((now_cpu[7] - prev_cpu[7]))
  d_steal=$((now_cpu[8] - prev_cpu[8]))

  total=$((d_user + d_nice + d_system + d_idle + d_iowait + d_irq + d_softirq + d_steal))
  if [ "$total" -le 0 ]; then
    total=1
  fi

  user_pct=$(awk -v v="$d_user" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  nice_pct=$(awk -v v="$d_nice" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  system_pct=$(awk -v v="$d_system" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  idle_pct=$(awk -v v="$d_idle" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  iowait_pct=$(awk -v v="$d_iowait" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  irq_pct=$(awk -v v="$d_irq" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  softirq_pct=$(awk -v v="$d_softirq" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  steal_pct=$(awk -v v="$d_steal" -v t="$total" 'BEGIN { printf "%.6f", v * 100 / t }')
  busy_pct=$(awk -v idle="$idle_pct" 'BEGIN { printf "%.6f", 100 - idle }')

  echo "$second,$now_ts,$dt_s,$user_pct,$nice_pct,$system_pct,$idle_pct,$iowait_pct,$irq_pct,$softirq_pct,$steal_pct,$busy_pct" >> "$OUTDIR/cpu_states.csv"

  now_net=($(read_net_stats))

  d_rx_packets=$((now_net[0] - prev_net[0]))
  d_rx_bytes=$((now_net[1] - prev_net[1]))
  d_rx_drops=$((now_net[2] - prev_net[2]))
  d_tx_packets=$((now_net[3] - prev_net[3]))
  d_tx_bytes=$((now_net[4] - prev_net[4]))
  d_tx_drops=$((now_net[5] - prev_net[5]))

  rx_pps=$(awk -v v="$d_rx_packets" -v dt="$dt_s" 'BEGIN { printf "%.6f", v / dt }')
  tx_pps=$(awk -v v="$d_tx_packets" -v dt="$dt_s" 'BEGIN { printf "%.6f", v / dt }')
  rx_gbps=$(awk -v v="$d_rx_bytes" -v dt="$dt_s" 'BEGIN { printf "%.9f", v * 8 / dt / 1000000000 }')
  tx_gbps=$(awk -v v="$d_tx_bytes" -v dt="$dt_s" 'BEGIN { printf "%.9f", v * 8 / dt / 1000000000 }')

  echo "$second,$now_ts,$dt_s,$d_rx_packets,$d_rx_bytes,$d_rx_drops,$d_tx_packets,$d_tx_bytes,$d_tx_drops,$rx_pps,$tx_pps,$rx_gbps,$tx_gbps" >> "$OUTDIR/net.csv"

  if [ "$RAPL_OK" -eq 1 ]; then
    now_energy_uj=$(cat "$ZONE/energy_uj")
    delta_uj=$((now_energy_uj - prev_energy_uj))

    if [ "$delta_uj" -lt 0 ] && [ "$max_energy_uj" -gt 0 ]; then
      delta_uj=$((delta_uj + max_energy_uj))
    fi

    energy_J=$(awk -v v="$delta_uj" 'BEGIN { printf "%.9f", v / 1000000 }')
    power_W=$(awk -v e="$energy_J" -v dt="$dt_s" 'BEGIN { printf "%.6f", e / dt }')

    echo "$second,$now_ts,$dt_s,$energy_J,$power_W" >> "$OUTDIR/power.csv"

    prev_energy_uj=$now_energy_uj
  else
    echo "$second,$now_ts,$dt_s,," >> "$OUTDIR/power.csv"
  fi

  for input in /sys/class/hwmon/hwmon*/temp*_input; do
    [ -e "$input" ] || continue

    hwmon_dir=$(dirname "$input")
    sensor=$(cat "$hwmon_dir/name" 2>/dev/null || echo unknown)
    label_file="${input%_input}_label"
    label=$(cat "$label_file" 2>/dev/null || basename "$input")

    sensor=$(echo "$sensor" | tr ',' '_')
    label=$(echo "$label" | tr ',' '_')

    raw=$(cat "$input")
    temp_C=$(awk -v v="$raw" 'BEGIN { printf "%.3f", v / 1000 }')

    echo "$second,$now_ts,$sensor,$label,$temp_C" >> "$OUTDIR/temperature.csv"
  done

  if [ -n "$PROG_IDS_CSV" ]; then
    for id in "${PROG_IDS[@]}"; do
      rt=$(get_bpf_field "$id" run_time_ns || echo 0)
      rc=$(get_bpf_field "$id" run_cnt || echo 0)

      rt=${rt:-0}
      rc=${rc:-0}

      delta_rt=$((rt - prev_bpf_rt[$id]))
      delta_rc=$((rc - prev_bpf_rc[$id]))

      if [ "$delta_rt" -lt 0 ]; then
        delta_rt=0
      fi

      if [ "$delta_rc" -lt 0 ]; then
        delta_rc=0
      fi

      bpf_cpu_pct=$(awk -v ns="$delta_rt" -v dt="$dt_s" 'BEGIN { printf "%.6f", ns * 100 / (dt * 1000000000) }')

      if [ "$delta_rc" -gt 0 ]; then
        avg_ns_per_run=$(awk -v ns="$delta_rt" -v c="$delta_rc" 'BEGIN { printf "%.6f", ns / c }')
      else
        avg_ns_per_run=0
      fi

      echo "$second,$now_ts,$id,$delta_rt,$delta_rc,$bpf_cpu_pct,$avg_ns_per_run" >> "$OUTDIR/bpf.csv"

      prev_bpf_rt["$id"]=$rt
      prev_bpf_rc["$id"]=$rc
    done
  fi

  prev_cpu=("${now_cpu[@]}")
  prev_net=("${now_net[@]}")
  prev_ts=$now_ts
done

[ -n "$MPSTAT_PID" ] && wait "$MPSTAT_PID" 2>/dev/null || true
[ -n "$PIDSTAT_PID" ] && wait "$PIDSTAT_PID" 2>/dev/null || true
[ -n "$PERF_PID" ] && wait "$PERF_PID" 2>/dev/null || true

echo "Monitoring complete: $OUTDIR"