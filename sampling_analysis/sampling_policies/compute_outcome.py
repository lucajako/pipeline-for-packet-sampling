import argparse
import csv
from pathlib import Path

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

ATTACKS = {
    "active_wiretap": {
        "pcap": "~/knad_final/active_wiretap/active_wiretap.pcapng",
        "per-packet_tl": "~/knad_final/active_wiretap/active_wiretap_flow_labels.csv",
        "per-flow_tl": "~/knad_final/active_wiretap/active_wiretap_per_flow_TL.csv",
        "prediction": "~/knad_final/active_wiretap/active_wiretap_predictions_noroot.csv",
        "metrics": "~/knad_final/active_wiretap/active_wiretap_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/active_wiretap/active_wiretap_list_pkts_it_10.csv",
        "outcome": "~/knad_final/active_wiretap/active_wiretap_outcome_it_10.csv"
    },
    "arp_mitm": {
        "pcap": "~/knad_final/arp_mitm/arp_mitm.pcapng",
        "per-packet_tl": "~/knad_final/arp_mitm/arp_mitm_flow_labels.csv",
        "per-flow_tl": "~/knad_final/arp_mitm/arp_mitm_per_flow_TL.csv",
        "prediction": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot.csv",
        "metrics": "~/knad_final/arp_mitm/arp_mitm_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/arp_mitm/arp_mitm_list_pkts_it_10.csv",
        "outcome": "~/knad_final/arp_mitm/arp_mitm_outcome_it_10.csv"
    },
    "fuzzing": {
        "pcap": "~/knad_final/fuzzing/fuzzing.pcapng",
        "per-packet_tl": "~/knad_final/fuzzing/fuzzing_flow_labels.csv",
        "per-flow_tl": "~/knad_final/fuzzing/fuzzing_per_flow_TL.csv",
        "prediction": "~/knad_final/fuzzing/fuzzing_predictions_noroot.csv",
        "metrics": "~/knad_final/fuzzing/fuzzing_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/fuzzing/fuzzing_list_pkts_it_10.csv",
        "outcome": "~/knad_final/fuzzing/fuzzing_outcome_it_10.csv"
    },
    "mirai_botnet": {
        "pcap": "~/knad_final/mirai_botnet/mirai_botnet_no_cdp.pcap",
        "per-packet_tl": "~/knad_final/mirai_botnet/mirai_botnet_flow_labels.csv",
        "per-flow_tl": "~/knad_final/mirai_botnet/mirai_botnet_per_flow_TL.csv",
        "prediction": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot.csv",
        "metrics": "~/knad_final/mirai_botnet/mirai_botnet_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/mirai_botnet/mirai_botnet_list_pkts_it_10.csv",
        "outcome": "~/knad_final/mirai_botnet/mirai_botnet_outcome_it_10.csv"
    },
    "os_scan": {
        "pcap": "~/knad_final/os_scan/os_scan.pcapng",
        "per-packet_tl": "~/knad_final/os_scan/os_scan_flow_labels.csv",
        "per-flow_tl": "~/knad_final/os_scan/os_scan_per_flow_TL.csv",
        "prediction": "~/knad_final/os_scan/os_scan_predictions_noroot.csv",
        "metrics": "~/knad_final/os_scan/os_scan_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/os_scan/os_scan_list_pkts_it_10.csv",
        "outcome": "~/knad_final/os_scan/os_scan_outcome_it_10.csv"
    },
    "ssdp_flood": {
        "pcap": "~/knad_final/ssdp_flood/ssdp_flood.pcap",
        "per-packet_tl": "~/knad_final/ssdp_flood/ssdp_flood_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssdp_flood/ssdp_flood_per_flow_TL.csv",
        "prediction": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot.csv",
        "metrics": "~/knad_final/ssdp_flood/ssdp_flood_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/ssdp_flood/ssdp_flood_list_pkts_it_10.csv",
        "outcome": "~/knad_final/ssdp_flood/ssdp_flood_outcome_it_10.csv"
    },
    "ssl_renegotiation": {
        "pcap": "~/knad_final/ssl_renegotiation/ssl_renegotiation.pcap",
        "per-packet_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_per_flow_TL.csv",
        "prediction": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot.csv",
        "metrics": "~/knad_final/ssl_renegotiation/ssl_renegotiation_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/ssl_renegotiation/ssl_renegotiation_list_pkts_it_10.csv",
        "outcome": "~/knad_final/ssl_renegotiation/ssl_renegotiation_outcome_it_10.csv"
    },
    "syn_dos": {
        "pcap": "~/knad_final/syn_dos/syn_dos.pcap",
        "per-packet_tl": "~/knad_final/syn_dos/syn_dos_flow_labels.csv",
        "per-flow_tl": "~/knad_final/syn_dos/syn_dos_per_flow_TL.csv",
        "prediction": "~/knad_final/syn_dos/syn_dos_predictions_noroot.csv",
        "metrics": "~/knad_final/syn_dos/syn_dos_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/syn_dos/syn_dos_list_pkts_it_10.csv",
        "outcome": "~/knad_final/syn_dos/syn_dos_outcome_it_10.csv"
    },
    "video_injection": {
        "pcap": "~/knad_final/video_injection/video_injection.pcapng",
        "per-packet_tl": "~/knad_final/video_injection/video_injection_flow_labels.csv",
        "per-flow_tl": "~/knad_final/video_injection/video_injection_per_flow_TL.csv",
        "prediction": "~/knad_final/video_injection/video_injection_predictions_noroot.csv",
        "metrics": "~/knad_final/video_injection/video_injection_metrics_it_10.csv",
        "list_of_sampled_pkt": "~/knad_final/video_injection/video_injection_list_pkts_it_10.csv",
        "outcome": "~/knad_final/video_injection/video_injection_outcome_it_10.csv"
    }
}

def compute_ml_metric(tp, fp, fn, tn, sampled):

    total = tp + fp + fn + tn

    accuracy = (tp + tn) / total if total > 0 else 0.0

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0

    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    balanced_accuracy = (recall + specificity) / 2

    return {
        "acc": accuracy,
        "pre": precision,
        "rec": recall,
        "spe": specificity,
        "fpr": fpr,
        "f1": f1,
        "ba": balanced_accuracy,
        "sampled": sampled
    }

def plot_metrics(a):

    df = pd.read_csv(str(Path(ATTACKS[a]["outcome"]).expanduser()))

    policies = {
        "NS": {
            "sampled_pkt": "ns_sampled_pkt",
            "ba_pkt": "ns_ba_pkt",
            "marker": "o",
            "linestyle": "-",
            "linewidth":2,
            "color": "#0B84FF"
        },
        "FS": {
            "sampled_pkt": "fs_sampled_pkt",
            "ba_pkt": "fs_ba_pkt",
            "marker": "s",
            "linestyle": "-",
            "linewidth":2,
            "color": "#FB1745",
        },
        "AS3": {
            "sampled_pkt": "as3_sampled_pkt",
            "ba_pkt": "as3_ba_pkt",
            "marker": "^",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#34C759"
        },
    }

    #plot.figure(figsize=(10, 6))
    fig, ax = plt.subplots(figsize=(12,7))
    plt.rcParams.update({"font.size": 20})

    for name, config in policies.items():

        stats = (
            df.groupby("rate")
            .agg(
                sampled_mean=(config["sampled_pkt"], "mean"),
                sampled_std=(config["sampled_pkt"], "std"),
                ba_mean=(config["ba_pkt"], "mean"),
                ba_std=(config["ba_pkt"], "std"),
            )
            .reset_index()
        )

        ax.errorbar(
            stats["sampled_mean"],
            stats["ba_mean"],
            xerr=stats["sampled_std"],
            yerr=stats["ba_std"],
            marker=config["marker"],
            capsize=3,
            linewidth=1.5,
            label=name,
        )

    ax.set_xlabel("Number of Sampled Packets", fontweight="semibold", labelpad=10, fontsize=30)
    #ax.set_ylabel("Balanced Accuracy", fontweight="semibold", labelpad=10, fontsize=24)
    plt.xscale("log")

    ax.grid(True, linestyle="--", alpha=0.4)
    #plt.grid(True, alpha=0.3, linestyle=":", color="gray")
    ax.legend(framealpha=1, facecolor="white", edgecolor="lightgray", fontsize=14)
    plt.ylim(0, 1.05)
    plt.tight_layout()
    plt.show()
    
    plt.savefig(str(Path(f"~/knad_final/{a}/{a}_ba_it_10.pdf").expanduser()))
    plt.close()

    #plt.plot(ns_sampled_pkt, ns_result, marker="o", linestyle="-", linewidth=2, color="#0B84FF", label="Naive")
    #plt.plot(fs_sampled_pkt, fs_result, marker="s", linestyle="-", linewidth=2, color="#FF375F", label="WASP")
    #plt.plot(as3_sampled_pkt, as3_result, marker="^", linestyle="-", linewidth=2, color="#34C759", label="AS3")

    return

def compute_outcomes(a):

    iterations = 10

    csv_outcome = []

    with open(str(Path(ATTACKS[a]["metrics"]).expanduser()), "r", newline="") as csvfile:

        reader = csv.DictReader(csvfile)

        for row in reader:

            rate = float(row["rate"])
            iteration = int(row["iteration"])

            result = {
                "rate": rate,
                "iteration": iteration,
            }

            for policy in ["ns", "fs", "as3"]:

                for level in ["pkt", "flow"]:

                    tp = int(row[f"{policy}_tp_{level}"])
                    fp = int(row[f"{policy}_fp_{level}"])
                    fn = int(row[f"{policy}_fn_{level}"])
                    tn = int(row[f"{policy}_tn_{level}"])
                    sampled = int(row[f"{policy}_sampled_{level}_count"])

                    metrics = compute_ml_metric(tp, fp, fn, tn, sampled)

                    for metric, value in metrics.items():
                        result[f"{policy}_{metric}_{level}"] = round(value, 4) if metric != "sampled" else value

            csv_outcome.append(result)


    print("Writing the outcomes...")
    with open(str(Path(f"~/knad_final/{a}/{a}_outcome_it_{iterations}.csv").expanduser()), "w", newline="") as csvfile:

        fieldnames = list(csv_outcome[0].keys())
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_outcome)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        #compute_outcomes(args.attack)
        plot_metrics(args.attack)
    else:
        print("error...")

    return

if __name__ == "__main__":
    main()