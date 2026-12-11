#!/usr/bin/env python3
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import os

# ============================================================
# CONFIGURATION
# ============================================================

PIPELINE_ORDER = [
    "raw_iperf3",
    "ebpf_header",
    "ebpf_fe",
    "ebpf_fr",
    "ebpf_kitsune"
]

PIPELINE_LABELS = {
    "raw_iperf3": "Raw",
    "ebpf_header": "Header",
    "ebpf_fe": "FE",
    "ebpf_fr": "Reader",
    "ebpf_kitsune": "Full NIDS"
}

TRAFFIC_ORDER = [
    "128",
    "128_offloads",
    "1500",
    "1500_offloads"
]

TRAFFIC_LABELS = {
    "128": "128 MTU",
    "128_offloads": "128 MTU + sw-based offloads",
    "1500": "1500 MTU",
    "1500_offloads": "1500 MTU + sw-based offloads"
}

HATCHES = ["-", "/", "\\", "x"]

# CPU states that actually compose the busy CPU
CPU_STATES = [
    "user_pct",
    "system_pct",
    "softirq_pct"
]

STATE_LABELS = {
    "user_pct": "User",
    "system_pct": "System",
    "softirq_pct": "SoftIRQ"
}

STATE_COLORS = {
    "user_pct": "tab:blue",
    "system_pct": "tab:orange",
    "softirq_pct": "tab:red"
}


def block_bootstrap_ci95(values, block_size=30, n_bootstrap=2000, seed=42):
    """
    Compute mean and 95% confidence interval using block bootstrap.

    This is better than treating all samples as independent,
    because second-by-second measurements are time-correlated.

    Parameters:
        values:
            1D array/list of samples.
        block_size:
            Number of consecutive samples per block.
            30 means blocks of 30 seconds.
        n_bootstrap:
            Number of bootstrap resamples.
        seed:
            Random seed for reproducibility.

    Returns:
        mean, ci95_half_width
    """

    arr = np.asarray(values, dtype=float)
    arr = arr[~np.isnan(arr)]

    if len(arr) == 0:
        return np.nan, 0.0

    mean = float(np.mean(arr))

    if len(arr) == 1:
        return mean, 0.0

    rng = np.random.default_rng(seed)

    n = len(arr)

    # If the sequence is shorter than the block size, fall back to normal bootstrap.
    if n < block_size:
        boot_means = []
        for _ in range(n_bootstrap):
            sample = rng.choice(arr, size=n, replace=True)
            boot_means.append(np.mean(sample))

        low, high = np.percentile(boot_means, [2.5, 97.5])
        return mean, float((high - low) / 2.0)

    # Build consecutive blocks.
    blocks = []
    for start in range(0, n - block_size + 1, block_size):
        blocks.append(arr[start:start + block_size])

    blocks = np.asarray(blocks)
    n_blocks = len(blocks)

    boot_means = []

    for _ in range(n_bootstrap):
        chosen_blocks = rng.integers(0, n_blocks, size=n_blocks)
        sample = blocks[chosen_blocks].reshape(-1)

        # Keep approximately the original length.
        sample = sample[:n]

        boot_means.append(np.mean(sample))

    low, high = np.percentile(boot_means, [2.5, 97.5])
    ci95_half_width = float((high - low) / 2.0)

    return mean, ci95_half_width


def extract_means_and_cis(net, metric_key, block_size=30, skip_raw_iperf3=False):
    """
    Build matrices:

        means[step_index, scenario_index]
        cis[step_index, scenario_index]

    from:

        net[metric_key][step][scenario]

    where each value is expected to be a list/array of samples.
    """

    means = np.zeros((len(PIPELINE_ORDER), len(TRAFFIC_ORDER)))
    cis = np.zeros((len(PIPELINE_ORDER), len(TRAFFIC_ORDER)))

    for i, step in enumerate(PIPELINE_ORDER):
        if skip_raw_iperf3 and step == "raw_iperf3":
            means[i, :] = 0.0
            cis[i, :] = 0.0
            continue
        for j, scenario in enumerate(TRAFFIC_ORDER):
            samples = net[metric_key][step][scenario]

            mean, ci95 = block_bootstrap_ci95(
                samples,
                block_size=block_size,
                n_bootstrap=2000,
                seed=42,
            )

            means[i, j] = mean
            cis[i, j] = ci95

    return means, cis


# ============================================================
# PLOTTING
# ============================================================

def plot_grouped_bar(
    net,
    metric_key,
    ylabel,
    title,
    output_path,
    scale_factor=1.0,
    block_size=30,
    ylim=None,
    skip_raw_iperf3=False
):
    """
    Plot grouped bar plot with 95% confidence interval.

    scale_factor:
        1.0   for throughput already in Gbps
        1e-6  for PPS -> Mpps
    """

    means, cis = extract_means_and_cis(
        net,
        metric_key,
        block_size=block_size,
        skip_raw_iperf3=skip_raw_iperf3
    )
    
    means = means * scale_factor
    cis = cis * scale_factor
    print(f"Means for {metric_key}:\n{means},\nCIs:\n{cis}")
    number_of_step = len(PIPELINE_ORDER) if not skip_raw_iperf3 else len(PIPELINE_ORDER) - 1

    x = np.arange(number_of_step)
    n_scenarios = len(TRAFFIC_ORDER)
    width = 0.8 / n_scenarios

    plt.rcParams.update({'font.size': 23})
    #fig, ax = plt.subplots(figsize=(10.5, 5.2))
    fig, ax = plt.subplots(figsize=(11, 7))

    for j, scenario in enumerate(TRAFFIC_ORDER):
        positions = x - 0.4 + width / 2 + j * width
        
        ax.bar(
            positions,
            means[1:, j] if skip_raw_iperf3 else means[:, j],
            width,
            yerr=cis[1:, j] if skip_raw_iperf3 else cis[:, j],
            capsize=4,
            label=TRAFFIC_LABELS.get(scenario, scenario),
            hatch=HATCHES[j % len(HATCHES)],
            edgecolor="black",
            linewidth=0.7,
        )
    
    #ax.set_title(title)
    ax.set_ylabel(ylabel)

    ax.set_xticks(x)
    ax.set_xticklabels(
        [PIPELINE_LABELS.get(step, step) for step in (PIPELINE_ORDER if not skip_raw_iperf3 else PIPELINE_ORDER[1:])],
        rotation=0,
    )

    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.7)

    ax.legend(
        loc="upper left" if metric_key=="p_w_gbit" or metric_key == "cpu_per_gbit" or metric_key == "avg_ns_per_run" or metric_key == "ebpf_cpu_pct" or metric_key == "coverage_ratio" else "lower left",
        ncol=1,
        #bbox_to_anchor=(1.015, 1.03),
        facecolor='white',
        edgecolor="black",
        frameon=True,
        fontsize=17,
        framealpha=1,
    )

    if metric_key=="power_W" or metric_key == "busy_pct" or metric_key == "ebpf_cpu_pct" or metric_key == "coverage_ratio":
        ax.set_yscale("linear")
    else:
        ax.set_yscale("log")
    if ylim:
        ax.set_ylim(ylim)

    fig.tight_layout()

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fig.savefig(output_path + ".pdf", bbox_inches="tight")

    plt.close(fig)

    print(f"Saved {output_path}.pdf")

'''
    Figure 1 - Network Performance
    - RX throughput (Gbps)
    - TX throughput (Gbps)
    - RX packet rate (Mpps)
    - TX packet rate (Mpps)
'''
def plot_all_network_figures(net, output_dir, block_size=30):
    
    plot_grouped_bar(
        net=net,
        metric_key="th_rx",
        ylabel="[Mbps]",
        title="RX throughput",
        output_path=os.path.join(output_dir, "rx_throughput"),
        scale_factor=1e3,
        block_size=block_size,
        ylim=(0.1, 2e4),
    )
    
    plot_grouped_bar(
        net=net,
        metric_key="th_tx",
        ylabel="[Mbps]",
        title="TX throughput",
        output_path=os.path.join(output_dir, "tx_throughput"),
        scale_factor=1e3,
        block_size=block_size,
        ylim=(0.1, 2e4),
    )

    plot_grouped_bar(
        net=net,
        metric_key="pps_rx",
        ylabel="[pps]",
        title="RX packet rate",
        output_path=os.path.join(output_dir, "rx_pps"),
        scale_factor=1.0,
        block_size=block_size,
        ylim = (1, 1e7)
    )

    plot_grouped_bar(
        net=net,
        metric_key="pps_tx",
        ylabel="[pps]",
        title="TX packet rate",
        output_path=os.path.join(output_dir, "tx_pps"),
        scale_factor=1.0,
        block_size=block_size,
        ylim=(1, 1e7)
    )

def plot_network_performance(datas, output_dir):

    net = {}

    net["th_rx"] = {}
    net["th_tx"] = {}
    net["pps_rx"] = {}
    net["pps_tx"] = {}

    
    for step in PIPELINE_ORDER:

        net["th_rx"][step] = {}
        net["th_tx"][step] = {}
        net["pps_rx"][step] = {}
        net["pps_tx"][step] = {}

        for scenario in TRAFFIC_ORDER:
            net["th_rx"][step][scenario] = datas[step][scenario]["rx_gbps"].values
            net["th_tx"][step][scenario] = datas[step][scenario]["tx_gbps"].values
            net["pps_rx"][step][scenario] = datas[step][scenario]["rx_pps"].values
            net["pps_tx"][step][scenario] = datas[step][scenario]["tx_pps"].values


    plot_all_network_figures(net, output_dir, block_size=30)


'''
    Figure 2 - Resource Cost
    - Average power consumption (Wh)
    - Energy efficiency (J/Gbps)
    - CPU busy percentage (%)
    - CPU efficiency (%/Gbps)
    - CPU decomposition (user, system, softirq, idle) (%)
'''
def plot_cpu_decomposition(cpu_usage, output_dir) -> None:

    # Plotting average power consumption
    plot_grouped_bar(
        net=cpu_usage,
        metric_key="power_W",
        ylabel="[W]",
        title="Average Power",
        output_path=os.path.join(output_dir, "avg_power"),
        scale_factor=1.0,
        block_size=30,
        ylim=(0, 15),
    )

    power_per_gbit = {}
    power_per_gbit["p_w_gbit"] = {}

    for step in PIPELINE_ORDER:
        power_per_gbit["p_w_gbit"][step] = {}
        for scenario in TRAFFIC_ORDER:
            th_rx = cpu_usage["th_rx"][step][scenario]
            th_tx = cpu_usage["th_tx"][step][scenario]
            th_total = th_rx + th_tx
            for i in range(len(th_total)):
                if th_total[i] == 0:
                    th_total[i] = 0.000001
            power_w = cpu_usage["power_W"][step][scenario]
            power_per_gbit["p_w_gbit"][step][scenario] = np.divide(power_w, th_total)
            #power_per_gbit["p_w_gbit"][step][scenario] = np.divide(power_w, (th_rx + th_tx), out=np.full_like(power_w, 100), where=(th_rx + th_tx)!=0)  # Avoid division by zero, set to a very high value if throughput is zero.

    # Plotting power efficiency (J/Gbit)
    plot_grouped_bar(
        net=power_per_gbit,
        metric_key="p_w_gbit",
        ylabel="[W/Gbps]",
        title="Power Efficiency",
        output_path=os.path.join(output_dir, "power_efficiency"),
        scale_factor=1.0,
        block_size=30,
        ylim=(0.1, 2*1e6),
    )

    # Plotting CPU busy percentage
    plot_grouped_bar(
        net=cpu_usage,
        metric_key="busy_pct",
        ylabel="[%]",
        title="CPU Busy Percentage",
        output_path=os.path.join(output_dir, "cpu_busy"),
        scale_factor=1.0,
        block_size=30,
        ylim=(1, 1e2+5),
    )

    cpu_per_gbit = {}
    cpu_per_gbit["cpu_per_gbit"] = {}

    for step in PIPELINE_ORDER:
        cpu_per_gbit["cpu_per_gbit"][step] = {}
        for scenario in TRAFFIC_ORDER:
            th_rx = cpu_usage["th_rx"][step][scenario]
            th_tx = cpu_usage["th_tx"][step][scenario]
            th_total = th_rx + th_tx
            for i in range(len(th_total)):
                if th_total[i] == 0:
                    th_total[i] = 0.000001
            busy_pct = cpu_usage["busy_pct"][step][scenario]
            cpu_per_gbit["cpu_per_gbit"][step][scenario] = np.divide(busy_pct, th_total)
            #cpu_per_gbit["cpu_per_gbit"][step][scenario] = np.divide(busy_pct, (th_rx + th_tx), out=np.full_like(busy_pct, 100), where=(th_rx + th_tx)!=0)  # Avoid division by zero, set to a very high value if throughput is zero.


    # Plotting CPU busy percentage
    plot_grouped_bar(
        net=cpu_per_gbit,
        metric_key="cpu_per_gbit",
        ylabel="[%/Gbps]",
        title="CPU Efficiency",
        output_path=os.path.join(output_dir, "cpu_efficiency"),
        scale_factor=1.0,
        block_size=30,
        ylim=(1, 1e6),
    )

    # Plotting CPU decomposition (user, system, softirq, idle)

    x = np.arange(len(PIPELINE_ORDER))
    n_scenarios = len(TRAFFIC_ORDER)
    group_width = 0.8
    bar_width = group_width / n_scenarios
    
    plt.rcParams.update({'font.size': 23})
    fig, ax = plt.subplots(figsize=(17, 7))

    HATCHES_HERE = {
        "128": "-",
        "128_offloads": "/",
        "1500": "\\",
        "1500_offloads": "x"
    }

    for step_idx, step in enumerate(PIPELINE_ORDER):

        for scenario_idx, scenario in enumerate(TRAFFIC_ORDER):

            ## Position this scenario inside the current step
            xpos = (
                x[step_idx]
                - group_width / 2
                + scenario_idx * bar_width
                + bar_width / 2
            )

            # Starting point for the stacked bar
            bottom = np.zeros(len(PIPELINE_ORDER))

            for state in CPU_STATES:

                sample = cpu_usage[state][step][scenario].mean(),

                ax.bar(
                    xpos,
                    sample,
                    width=bar_width,
                    bottom=bottom,
                    color=STATE_COLORS[state],
                    hatch=HATCHES_HERE[scenario],
                    edgecolor="black",
                    linewidth=0.8
                )

                # Next CPU state starts from top of previous one
                bottom += sample


    ax.set_xticks(x)
    ax.set_xticklabels(
        [PIPELINE_LABELS.get(step, step) for step in PIPELINE_ORDER],
        rotation=0,
    )

    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.7)

    ax.set_ylabel("[%]")
    ax.set_ylim(0, 105)
    ax.set_yscale("linear")

    state_handles = [
        Patch(
            facecolor=STATE_COLORS[state],
            edgecolor="black",
            label=STATE_LABELS[state]
        )
        for state in CPU_STATES
    ]

    legend_states = ax.legend(
        handles=state_handles,
        title="CPU State",
        loc="center right",
        ncol=1,
        facecolor="white",
        edgecolor="black",
        frameon=True,
        fontsize=17,
        framealpha=1
    )

    ax.add_artist(legend_states)

    scenario_handles = [
        Patch(
            facecolor="white",
            edgecolor="black",
            hatch=HATCHES_HERE[scenario],
            label=TRAFFIC_LABELS[scenario]
        )
        for scenario in TRAFFIC_ORDER
    ]

    legend_scenarios = ax.legend(
        handles=scenario_handles,
        title="Scenario",
        loc="upper right",
        ncol=1,
        facecolor="white",
        edgecolor="black",
        frameon=True,
        fontsize=17,
        framealpha=1
    )

    ax.add_artist(legend_states)
    ax.add_artist(legend_scenarios)

    fig.tight_layout()

    output_path = os.path.join(output_dir, "cpu_decomposition")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fig.savefig(output_path + ".pdf", bbox_inches="tight")

    plt.close(fig)

    print(f"Saved {output_path}.pdf")
'''
    # for debugging
    for scenario in TRAFFIC_ORDER:

        print("\n", scenario)

        for step in PIPELINE_ORDER:

            user = np.mean(
                cpu_usage["user_pct"][step][scenario]
            )

            system = np.mean(
                cpu_usage["system_pct"][step][scenario]
            )

            softirq = np.mean(
                cpu_usage["softirq_pct"][step][scenario]
            )

            busy = np.mean(
                cpu_usage["busy_pct"][step][scenario]
            )

            print(
                f"{step:10s} | "
                f"user={user:6.2f} | "
                f"system={system:6.2f} | "
                f"softirq={softirq:6.2f} | "
                f"sum={user + system + softirq:6.2f} | "
                f"busy={busy:6.2f}"
            )

    print(cpu_usage["user_pct"]["ebpf_header"]["1500"])
    print("\n\n")
    print(cpu_usage["system_pct"]["ebpf_header"]["1500"])
    print("\n\n")
    print(cpu_usage["softirq_pct"]["ebpf_header"]["1500"])
'''

def plot_resource_cost(datas, output_dir):

    cpu_usage = {}

    cpu_usage["user_pct"] = {}
    cpu_usage["system_pct"] = {}
    cpu_usage["idle_pct"] = {}
    cpu_usage["softirq_pct"] = {}
    cpu_usage["busy_pct"] = {}
    cpu_usage["energy_J"] = {}
    cpu_usage["power_W"] = {}
    cpu_usage["th_rx"] = {}
    cpu_usage["th_tx"] = {}

    for step in PIPELINE_ORDER:
        

        cpu_usage["user_pct"][step] = {}
        cpu_usage["system_pct"][step] = {}
        cpu_usage["idle_pct"][step] = {}
        cpu_usage["softirq_pct"][step] = {}
        cpu_usage["busy_pct"][step] = {}
        cpu_usage["energy_J"][step] = {}
        cpu_usage["power_W"][step] = {}
        cpu_usage["th_rx"][step] = {}
        cpu_usage["th_tx"][step] = {}
        
        for scenario in TRAFFIC_ORDER:

            cpu_usage["user_pct"][step][scenario] = datas[step][scenario]["user_pct"].values
            cpu_usage["system_pct"][step][scenario] = datas[step][scenario]["system_pct"].values
            cpu_usage["idle_pct"][step][scenario] = datas[step][scenario]["idle_pct"].values
            cpu_usage["softirq_pct"][step][scenario] = datas[step][scenario]["softirq_pct"].values
            cpu_usage["busy_pct"][step][scenario] = datas[step][scenario]["busy_pct"].values
            cpu_usage["energy_J"][step][scenario] = datas[step][scenario]["energy_J"].values
            cpu_usage["power_W"][step][scenario] = datas[step][scenario]["power_W"].values
            cpu_usage["th_rx"][step][scenario] = datas[step][scenario]["rx_gbps"].values
            cpu_usage["th_tx"][step][scenario] = datas[step][scenario]["tx_gbps"].values

    plot_cpu_decomposition(cpu_usage, output_dir)

'''
    Figure 3 - eBPF Cost
    - Average time per eBPF run (ns/run)
    - Average eBPF run per second (run/s)
    - Average eBPF CPU percentage (%)
    - Coverage ration between eBPF runs and RX packets (%)
'''
def plot_ebpf_metrics(ebpf_metrics, output_dir):

    ns_run = {}
    ns_run["avg_ns_per_run"] = {}
    for step in PIPELINE_ORDER:
        if step != "raw_iperf3":
            ns_run["avg_ns_per_run"][step] = {}
            for scenario in TRAFFIC_ORDER:
                result = np.empty(len(ebpf_metrics["delta_run_time_ns"][step][scenario]))
                for i in range(len(ebpf_metrics["delta_run_time_ns"][step][scenario])):
                    if ebpf_metrics["delta_run_cnt"][step][scenario][i] != 0:
                        result[i] = ebpf_metrics["delta_run_time_ns"][step][scenario][i] / ebpf_metrics["delta_run_cnt"][step][scenario][i]
                    else:
                        result[i] = np.nan
                maximum = np.nanmax(result)
                for i in range(len(result)):
                    if result[i] == np.nan:
                        result[i] = maximum
                ns_run["avg_ns_per_run"][step][scenario] = result

    plot_grouped_bar(
        net=ns_run,
        metric_key="avg_ns_per_run",
        ylabel="[ns/run]",
        title="Average time per eBPF run",
        output_path=os.path.join(output_dir, "avg_ns_per_run"),
        scale_factor=1.0,
        block_size=30,
        ylim=(1, 1e5),
        skip_raw_iperf3=True
    )

    run_s = {}
    run_s["tot_run_per_s"] = {}

    for step in PIPELINE_ORDER:
        if step != "raw_iperf3":
            run_s["tot_run_per_s"][step] = {}
            for scenario in TRAFFIC_ORDER:
                run_s["tot_run_per_s"][step][scenario] = ebpf_metrics["delta_run_cnt"][step][scenario].sum() / 3600.0

    plot_grouped_bar(
        net=run_s,
        metric_key="tot_run_per_s",
        ylabel="[run/s]",
        title="Average eBPF run per second",
        output_path=os.path.join(output_dir, "tot_run_per_s"),
        scale_factor=1.0,
        block_size=30,
        ylim=(1, 2*1e6),
        skip_raw_iperf3=True
    )

    cpu_time = {}
    cpu_time["ebpf_cpu_pct"] = {}

    for step in PIPELINE_ORDER:
        if step != "raw_iperf3":
            cpu_time["ebpf_cpu_pct"][step] = {}
            for scenario in TRAFFIC_ORDER:
                cpu_time["ebpf_cpu_pct"][step][scenario] = ebpf_metrics["bpf_cpu_pct"][step][scenario]

    plot_grouped_bar(
        net=cpu_time,
        metric_key="ebpf_cpu_pct",
        ylabel="[%]",
        title="Average eBPF CPU percentage",
        output_path=os.path.join(output_dir, "ebpf_cpu_pct"),
        scale_factor=1.0,
        block_size=30,
        ylim=(0, 100),
        skip_raw_iperf3=True
    )

    coverage_ratio = {}
    coverage_ratio["coverage_ratio"] = {}
    '''
    for step in PIPELINE_ORDER:
        if step != "raw_iperf3":
            coverage_ratio["coverage_ratio"][step] = {}
            for scenario in TRAFFIC_ORDER:
                count_zero = 0
                count_value = 0
                count_nan = 0
                #ratio_result = np.empty(len(ebpf_metrics["delta_run_cnt"][step][scenario]))
                ratio_result = []
                ratio_result = np.array(ratio_result)
                for i in range(len(ebpf_metrics["delta_run_cnt"][step][scenario])):
                    if (ebpf_metrics["delta_run_cnt"][step][scenario][i] == 0 and ebpf_metrics["rx_pps"][step][scenario][i] != 0 or ebpf_metrics["delta_run_cnt"][step][scenario][i] != 0 and ebpf_metrics["rx_pps"][step][scenario][i] == 0):
                        count_zero += 1
                        #ratio_result[i] = 0.0
                        #ratio_result = np.append(ratio_result, [1.0])
                        continue
                    elif ebpf_metrics["delta_run_cnt"][step][scenario][i] != 0 and ebpf_metrics["rx_pps"][step][scenario][i] != 0:
                        count_value += 1
                        #ratio_result[i] = ebpf_metrics["delta_run_cnt"][step][scenario][i] / ebpf_metrics["rx_pps"][step][scenario][i]
                        j = ebpf_metrics["delta_run_cnt"][step][scenario][i] / ebpf_metrics["rx_pps"][step][scenario][i]
                        ratio_result = np.append(ratio_result, [j])
                        #print(f"Step: {step}, Scenario: {scenario}, Sample {i}: delta_run_cnt={ebpf_metrics['delta_run_cnt'][step][scenario][i]}, rx_pps={ebpf_metrics['rx_pps'][step][scenario][i]}")
                    else:
                        #ratio_result = np.append(ratio_result, [1.0])
                        count_nan += 1
                        #ratio_result[i] = 1.0
                        continue
                print(f"Step: {step}, Scenario: {scenario}, Coverage ratio samples: {ratio_result}, len ratio: {len(ratio_result)}, len delta run cnt: {len(ebpf_metrics["delta_run_cnt"][step][scenario])}, zeros: {count_zero}, value: {count_value}, nan: {count_nan}")
    '''
    '''
                minimum_ratio = np.nanmin(ratio_result)
                maximum_ratio = np.nanmax(ratio_result)
                average_ratio = np.nanmean(ratio_result)
                nan_count = 0
                zero_count = 0
                for i in range(len(ratio_result)):
                    if ratio_result[i] == np.nan:
                        nan_count += 1
                        #ratio_result[i] = minimum_ratio if 1.0 - minimum_ratio < maximum_ratio - 1.0 else maximum_ratio
                        ratio_result[i] = average_ratio
                    if ratio_result[i] == 0.0:
                        zero_count += 1
                        #ratio_result[i] = minimum_ratio if 1.0 - minimum_ratio < maximum_ratio - 1.0 else maximum_ratio
                        ratio_result[i] = average_ratio
                print(nan_count, "NaN values found in coverage ratio for step", step, "and scenario", scenario, "out of", len(ratio_result), "samples.")
                print(zero_count, "zero values found in coverage ratio for step", step, "and scenario", scenario, "out of", len(ratio_result), "samples.")
    '''
    for step in PIPELINE_ORDER:
            if step != "raw_iperf3":
                coverage_ratio["coverage_ratio"][step] = {}
                for scenario in TRAFFIC_ORDER:
                    counter_ebpf_run = 0
                    counter_pps_rx = 0
                    counter_pps_rx = ebpf_metrics["rx_pps"][step][scenario].sum()
                    counter_ebpf_run = ebpf_metrics["delta_run_cnt"][step][scenario].sum()
                    
                    coverage_ratio["coverage_ratio"][step][scenario] = ( counter_ebpf_run / counter_pps_rx ) * 100.0 - 100.0

    for step in PIPELINE_ORDER:
            if step != "raw_iperf3":
                print(f"Step {step}")
                print(f"128;128_offloads;1500;1500_offloads")
                print(f"{coverage_ratio["coverage_ratio"][step]["128"]};{coverage_ratio["coverage_ratio"][step]["128_offloads"]};{coverage_ratio["coverage_ratio"][step]["1500"]};{coverage_ratio["coverage_ratio"][step]["1500_offloads"]}")
    
    number_of_step = len(PIPELINE_ORDER) - 1
    steps = [ step for step in PIPELINE_ORDER if step != "raw_iperf3"]
    x = np.arange(number_of_step)
    n_scenarios = len(TRAFFIC_ORDER)
    width = 0.8 / n_scenarios

    plt.rcParams.update({'font.size': 23})
    #fig, ax = plt.subplots(figsize=(10.5, 5.2))
    fig, ax = plt.subplots(figsize=(11, 7))

    for j, scenario in enumerate(TRAFFIC_ORDER):
        positions = x - 0.4 + width / 2 + j * width

        values = [
            coverage_ratio["coverage_ratio"][step][scenario]
            for step in steps
        ]
        
        ax.bar(
            positions,
            values,
            width,
            capsize=4,
            label=TRAFFIC_LABELS.get(scenario, scenario),
            hatch=HATCHES[j % len(HATCHES)],
            edgecolor="black",
            linewidth=0.7,
        )
    
    #ax.set_title(title)
    ax.set_ylabel("[%]")

    ax.set_xticks(x)
    ax.set_xticklabels(
        [PIPELINE_LABELS.get(step, step) for step in (PIPELINE_ORDER[1:])],
        rotation=0,
    )

    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.7)

    ax.legend(
        loc="upper left",
        ncol=1,
        #bbox_to_anchor=(1.015, 1.03),
        facecolor='white',
        edgecolor="black",
        frameon=True,
        fontsize=17,
        framealpha=1,
    )

    ax.set_yscale("linear")
    ax.set_ylim(-3,3)

    fig.tight_layout()

    os.makedirs(os.path.dirname(output_dir), exist_ok=True)

    fig.savefig(output_dir + "/new_coverage_ratio.pdf", bbox_inches="tight")

    plt.close(fig)

    print(f"Saved {output_dir}/new_coverage_ratio.pdf")

    return


def plot_ebpf_cost(datas, output_dir):

    ebpf_metrics = {}
    
    ebpf_metrics["rx_pps"] = {}
    ebpf_metrics["delta_run_time_ns"] = {}
    ebpf_metrics["delta_run_cnt"] = {}
    ebpf_metrics["bpf_cpu_pct"] = {}
    ebpf_metrics["avg_ns_per_run"] = {}

    for step in PIPELINE_ORDER:
        
        ebpf_metrics["rx_pps"][step] = {}
        ebpf_metrics["delta_run_time_ns"][step] = {}
        ebpf_metrics["delta_run_cnt"][step] = {}
        ebpf_metrics["bpf_cpu_pct"][step] = {}
        ebpf_metrics["avg_ns_per_run"][step] = {}

        for scenario in TRAFFIC_ORDER:

            ebpf_metrics["rx_pps"][step][scenario] = datas[step][scenario]["rx_pps"].values
            ebpf_metrics["delta_run_time_ns"][step][scenario] = datas[step][scenario]["delta_run_time_ns"].values
            ebpf_metrics["delta_run_cnt"][step][scenario] = datas[step][scenario]["delta_run_cnt"].values
            ebpf_metrics["bpf_cpu_pct"][step][scenario] = datas[step][scenario]["bpf_cpu_pct"].values
            ebpf_metrics["avg_ns_per_run"][step][scenario] = datas[step][scenario]["avg_ns_per_run"].values
            
    plot_ebpf_metrics(ebpf_metrics, output_dir)

def plot_cpu_decomposition2(datas, output_dir):
    cpu_dec = {}

    cpu_dec["bpf_cpu_pct"] = {}
    cpu_dec["user_pct"] = {}
    cpu_dec["system_pct"] = {}
    cpu_dec["idle_pct"] = {}
    cpu_dec["softirq_pct"] = {}

    for step in PIPELINE_ORDER:
        #print(f"Processing step: {step} with 128, 128_off,1550,1500_off scenarios")
        cpu_dec["bpf_cpu_pct"][step] = {}
        cpu_dec["user_pct"][step] = {}
        cpu_dec["system_pct"][step] = {}
        cpu_dec["idle_pct"][step] = {}
        cpu_dec["softirq_pct"][step] = {}

        for scenario in TRAFFIC_ORDER:
            cpu_dec["user_pct"][step][scenario] = datas[step][scenario]["user_pct"].values
            cpu_dec["system_pct"][step][scenario] = datas[step][scenario]["system_pct"].values
            cpu_dec["idle_pct"][step][scenario] = datas[step][scenario]["idle_pct"].values
            cpu_dec["softirq_pct"][step][scenario] = datas[step][scenario]["softirq_pct"].values

            if step != "raw_iperf3":
                cpu_dec["bpf_cpu_pct"][step][scenario] = datas[step][scenario]["bpf_cpu_pct"].values
                cpu_dec["softirq_pct"][step][scenario] = cpu_dec["softirq_pct"][step][scenario] - cpu_dec["bpf_cpu_pct"][step][scenario]

            #print(f"User: {np.mean(cpu_dec['user_pct'][step][scenario]):.2f}, System: {np.mean(cpu_dec['system_pct'][step][scenario]):.2f}, SoftIRQ: {np.mean(cpu_dec['softirq_pct'][step][scenario]):.2f}, eBPF CPU: {np.mean(cpu_dec['bpf_cpu_pct'][step][scenario] if step != "raw_iperf3" else 0):.2f}")

    #for step in PIPELINE_ORDER:
        #for scenario in TRAFFIC_ORDER:
            #print(f"Step: {step}, Scenario: {scenario}, User: {np.mean(cpu_dec['user_pct'][step][scenario]):.2f}, System: {np.mean(cpu_dec['system_pct'][step][scenario]):.2f}, SoftIRQ: {np.mean(cpu_dec['softirq_pct'][step][scenario]):.2f}, eBPF CPU: {np.mean(cpu_dec['bpf_cpu_pct'][step][scenario]):.2f}")
    # Plotting CPU decomposition (user, system, softirq, idle)
    
    CPU_STATES_EBPF = [
        "user_pct",
        "system_pct",
        "softirq_pct",
        "bpf_cpu_pct"
    ]

    STATE_LABELS_EBPF = {
        "user_pct": "User",
        "system_pct": "System",
        "softirq_pct": "SoftIRQ (NAPI/driver + NET_RX)",
        "bpf_cpu_pct": "SoftIRQ (eBPF)"
    }

    STATE_COLORS_EBPF = {
        "user_pct": "tab:blue",
        "system_pct": "tab:orange",
        "softirq_pct": "tab:red",
        "bpf_cpu_pct": "tab:green"
    }

    
    x = np.arange(len(PIPELINE_ORDER))
    n_scenarios = len(TRAFFIC_ORDER)
    group_width = 0.8
    bar_width = group_width / n_scenarios
    
    plt.rcParams.update({'font.size': 23})
    fig, ax = plt.subplots(figsize=(11, 7))
    HATCHES_EBPF = {
        "128": "-",
        "128_offloads": "/",
        "1500": "\\",
        "1500_offloads": "x"
    }

    for step_idx, step in enumerate(PIPELINE_ORDER):

        for scenario_idx, scenario in enumerate(TRAFFIC_ORDER):

            ## Position this scenario inside the current step
            xpos = (
                x[step_idx]
                - group_width / 2
                + scenario_idx * bar_width
                + bar_width / 2
            )

            # Starting point for the stacked bar
            bottom = np.zeros(len(PIPELINE_ORDER))

            for state in CPU_STATES_EBPF:

                if step == "raw_iperf3" and state == "bpf_cpu_pct":
                    continue
                sample = cpu_dec[state][step][scenario].mean(),

                ax.bar(
                    xpos,
                    sample,
                    width=bar_width,
                    bottom=bottom,
                    color=STATE_COLORS_EBPF[state],
                    hatch=HATCHES_EBPF[scenario],
                    edgecolor="black",
                    linewidth=0.8
                )

                # Next CPU state starts from top of previous one
                bottom += sample


    ax.set_xticks(x)
    ax.set_xticklabels(
        [PIPELINE_LABELS.get(step, step) for step in PIPELINE_ORDER],
        rotation=0,
    )

    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.7)

    ax.set_ylabel("[%]")
    ax.set_ylim(0, 105)
    ax.set_yscale("linear")

    state_handles = [
        Patch(
            facecolor=STATE_COLORS_EBPF[state],
            edgecolor="black",
            label=STATE_LABELS_EBPF[state]
        )
        for state in CPU_STATES_EBPF
    ]

    legend_states = ax.legend(
        handles=state_handles,
        title="CPU State",
        loc="center right",
        ncol=1,
        facecolor="white",
        edgecolor="black",
        frameon=True,
        fontsize=14,
        framealpha=1
    )

    ax.add_artist(legend_states)

    scenario_handles = [
        Patch(
            facecolor="white",
            edgecolor="black",
            hatch=HATCHES_EBPF[scenario],
            label=TRAFFIC_LABELS[scenario]
        )
        for scenario in TRAFFIC_ORDER
    ]

    legend_scenarios = ax.legend(
        handles=scenario_handles,
        title="Scenario",
        loc="upper right",
        ncol=1,
        facecolor="white",
        edgecolor="black",
        frameon=True,
        fontsize=14,
        framealpha=1
    )

    ax.add_artist(legend_states)
    ax.add_artist(legend_scenarios)

    fig.tight_layout()

    output_path = os.path.join(output_dir, "cpu_decomposition_ebpf")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fig.savefig(output_path + ".pdf", bbox_inches="tight")

    plt.close(fig)

    print(f"Saved {output_path}.pdf")

    return

'''
    Collecting all the data and generating the plots for network performance, resource cost, and eBPF cost.
'''
def main():

    datas = {}
    output_dir = "../plots2"

    for step in PIPELINE_ORDER:
        datas[step] = {}

        for scenario in TRAFFIC_ORDER:
            
            input_dir = f'/home/giacometti/matching_the_high_speed_throughput/plotting/performance/data/{scenario}/{step}/all_stats.csv'
            
            df = pd.read_csv(os.path.join(os.path.dirname(__file__), input_dir))
            datas[step][scenario] = df

    #plot_network_performance(datas, os.path.join(os.path.dirname(__file__), output_dir))
    #plot_resource_cost(datas, os.path.join(os.path.dirname(__file__), output_dir))
    #plot_ebpf_cost(datas, os.path.join(os.path.dirname(__file__), output_dir))
    #plot_cpu_decomposition2(datas, os.path.join(os.path.dirname(__file__), output_dir))            


if __name__ == "__main__":
    main()
