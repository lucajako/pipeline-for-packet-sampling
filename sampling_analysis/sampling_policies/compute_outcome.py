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
        "metrics_ebpf": "~/knad_final/active_wiretap/active_wiretap_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/active_wiretap/active_wiretap_list_pkts_it_10.csv",
        "outcome": "~/knad_final/active_wiretap/active_wiretap_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/active_wiretap/active_wiretap_outcome_it_10_ebpf.csv"
    },
    "arp_mitm": {
        "pcap": "~/knad_final/arp_mitm/arp_mitm.pcapng",
        "per-packet_tl": "~/knad_final/arp_mitm/arp_mitm_flow_labels.csv",
        "per-flow_tl": "~/knad_final/arp_mitm/arp_mitm_per_flow_TL.csv",
        "prediction": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot.csv",
        "metrics": "~/knad_final/arp_mitm/arp_mitm_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/arp_mitm/arp_mitm_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/arp_mitm/arp_mitm_list_pkts_it_10.csv",
        "outcome": "~/knad_final/arp_mitm/arp_mitm_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/arp_mitm/arp_mitm_outcome_it_10_ebpf.csv"
    },
    "fuzzing": {
        "pcap": "~/knad_final/fuzzing/fuzzing.pcapng",
        "per-packet_tl": "~/knad_final/fuzzing/fuzzing_flow_labels.csv",
        "per-flow_tl": "~/knad_final/fuzzing/fuzzing_per_flow_TL.csv",
        "prediction": "~/knad_final/fuzzing/fuzzing_predictions_noroot.csv",
        "metrics": "~/knad_final/fuzzing/fuzzing_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/fuzzing/fuzzing_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/fuzzing/fuzzing_list_pkts_it_10.csv",
        "outcome": "~/knad_final/fuzzing/fuzzing_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/fuzzing/fuzzing_outcome_it_10_ebpf.csv"
    },
    "mirai_botnet": {
        "pcap": "~/knad_final/mirai_botnet/mirai_botnet_no_cdp.pcap",
        "per-packet_tl": "~/knad_final/mirai_botnet/mirai_botnet_flow_labels.csv",
        "per-flow_tl": "~/knad_final/mirai_botnet/mirai_botnet_per_flow_TL.csv",
        "prediction": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot.csv",
        "metrics": "~/knad_final/mirai_botnet/mirai_botnet_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/mirai_botnet/mirai_botnet_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/mirai_botnet/mirai_botnet_list_pkts_it_10.csv",
        "outcome": "~/knad_final/mirai_botnet/mirai_botnet_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/mirai_botnet/mirai_botnet_outcome_it_10_ebpf.csv"
    },
    "os_scan": {
        "pcap": "~/knad_final/os_scan/os_scan.pcapng",
        "per-packet_tl": "~/knad_final/os_scan/os_scan_flow_labels.csv",
        "per-flow_tl": "~/knad_final/os_scan/os_scan_per_flow_TL.csv",
        "prediction": "~/knad_final/os_scan/os_scan_predictions_noroot.csv",
        "metrics": "~/knad_final/os_scan/os_scan_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/os_scan/os_scan_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/os_scan/os_scan_list_pkts_it_10.csv",
        "outcome": "~/knad_final/os_scan/os_scan_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/os_scan/os_scan_outcome_it_10_ebpf.csv"
    },
    "ssdp_flood": {
        "pcap": "~/knad_final/ssdp_flood/ssdp_flood.pcap",
        "per-packet_tl": "~/knad_final/ssdp_flood/ssdp_flood_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssdp_flood/ssdp_flood_per_flow_TL.csv",
        "prediction": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot.csv",
        "metrics": "~/knad_final/ssdp_flood/ssdp_flood_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/ssdp_flood/ssdp_flood_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/ssdp_flood/ssdp_flood_list_pkts_it_10.csv",
        "outcome": "~/knad_final/ssdp_flood/ssdp_flood_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/ssdp_flood/ssdp_flood_outcome_it_10_ebpf.csv"
    },
    "ssl_renegotiation": {
        "pcap": "~/knad_final/ssl_renegotiation/ssl_renegotiation.pcap",
        "per-packet_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_per_flow_TL.csv",
        "prediction": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot.csv",
        "metrics": "~/knad_final/ssl_renegotiation/ssl_renegotiation_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/ssl_renegotiation/ssl_renegotiation_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/ssl_renegotiation/ssl_renegotiation_list_pkts_it_10.csv",
        "outcome": "~/knad_final/ssl_renegotiation/ssl_renegotiation_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/ssl_renegotiation/ssl_renegotiation_outcome_it_10_ebpf.csv"
    },
    "syn_dos": {
        "pcap": "~/knad_final/syn_dos/syn_dos.pcap",
        "per-packet_tl": "~/knad_final/syn_dos/syn_dos_flow_labels.csv",
        "per-flow_tl": "~/knad_final/syn_dos/syn_dos_per_flow_TL.csv",
        "prediction": "~/knad_final/syn_dos/syn_dos_predictions_noroot.csv",
        "metrics": "~/knad_final/syn_dos/syn_dos_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/syn_dos/syn_dos_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/syn_dos/syn_dos_list_pkts_it_10.csv",
        "outcome": "~/knad_final/syn_dos/syn_dos_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/syn_dos/syn_dos_outcome_it_10_ebpf.csv"
    },
    "video_injection": {
        "pcap": "~/knad_final/video_injection/video_injection.pcapng",
        "per-packet_tl": "~/knad_final/video_injection/video_injection_flow_labels.csv",
        "per-flow_tl": "~/knad_final/video_injection/video_injection_per_flow_TL.csv",
        "prediction": "~/knad_final/video_injection/video_injection_predictions_noroot.csv",
        "metrics": "~/knad_final/video_injection/video_injection_metrics_it_10.csv",
        "metrics_ebpf": "~/knad_final/video_injection/video_injection_metrics_it_10_ebpf.csv",
        "list_of_sampled_pkt": "~/knad_final/video_injection/video_injection_list_pkts_it_10.csv",
        "outcome": "~/knad_final/video_injection/video_injection_outcome_it_10.csv",
        "outcome_ebpf": "~/knad_final/video_injection/video_injection_outcome_it_10_ebpf.csv"
    }
}

RATES = [0.0000025, 0.000005, 0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1]
IMPORTANT_RATES = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1]

def operation_problem(a, ebpf):

    if ebpf == "yes":
        df = pd.read_csv(str(Path(ATTACKS[a]["outcome_ebpf"]).expanduser()))
    else:
        df = pd.read_csv(str(Path(ATTACKS[a]["outcome"]).expanduser()))
    
    beta = 0.9

    ns_sampled_pkt_pr_1 = df[df["rate"] == 1]["ns_sampled_pkt"].mean()
    ns_hba_pr_1 = df[df["rate"] == 1]["ns_hba"].mean()
    ns_hf1_pr_1 = df[df["rate"] == 1]["ns_hf1"].mean()
    #ns_hacc_pr_1 = df[df["rate"] == 1]["ns_hacc"].mean()
    ns_hrec_pr_1 = df[df["rate"] == 1]["ns_hrec"].mean()
    ns_hpre_pr_1 = df[df["rate"] == 1]["ns_hpre"].mean()
    ns_hfpr_pr_1 = df[df["rate"] == 1]["ns_hfpr"].mean()
    
    min_rate = (17, 1) # starting from the maximum

    stats = (
        df.groupby("rate")
        .agg(
            sampled_mean=("as3_amp_exp_10_sampled_pkt", "mean"),
            hba_mean=("as3_amp_exp_10_hba", "mean"),
            hf1_mean=("as3_amp_exp_10_hf1", "mean"),
            hacc_mean=("as3_amp_exp_10_hacc", "mean"),
            hrec_mean=("as3_amp_exp_10_hrec", "mean"),
            hpre_mean=("as3_amp_exp_10_hpre", "mean"),
            hfpr_mean=("as3_amp_exp_10_hfpr", "mean")
        )
        .reset_index()
    )

    for i, r in enumerate(stats["rate"]):
        #print(f"{i}, {r}")
        if  stats["hba_mean"][i] >= beta * ns_hba_pr_1   \
        and stats["hf1_mean"][i] >= beta * ns_hf1_pr_1   \
        and stats["hrec_mean"][i] >= beta * ns_hrec_pr_1 \
        and stats["hpre_mean"][i] >= beta * ns_hpre_pr_1:
            min_rate = (i,r)
            break

    print(f"Minimum AS3 sampling rate for {a} with beta={beta} -> {min_rate[1]};\n\
            ASP_ns: {round(ns_sampled_pkt_pr_1, 4)} - ASP_as3: {round(stats['sampled_mean'][min_rate[0]], 4)}\n\
            HBA_ns: {round(ns_hba_pr_1, 4)} - HBA_as3: {round(stats['hba_mean'][min_rate[0]], 4)}\n\
            HF1_ns: {round(ns_hf1_pr_1, 4)} - HF1_as3: {round(stats['hf1_mean'][min_rate[0]], 4)}\n\
            HREC_ns: {round(ns_hrec_pr_1, 4)} - HREC_as3: {round(stats['hrec_mean'][min_rate[0]], 4)}\n\
            HPRE_ns: {round(ns_hpre_pr_1, 4)} - HPRE_as3: {round(stats['hpre_mean'][min_rate[0]], 4)}\n\
            HFPR_ns: {round(ns_hfpr_pr_1, 4)} - HFPR_as3: {round(stats['hfpr_mean'][min_rate[0]], 4)}\n\
            ratio = {round(stats['sampled_mean'][min_rate[0]] / ns_sampled_pkt_pr_1, 4)}"
    )

    print(f"AS3 sampling values for {a} with rate=1.0;\n\
                ASP_ns: {round(ns_sampled_pkt_pr_1, 4)} - ASP_as3: {round(stats['sampled_mean'][17], 4)}\n\
                HBA_ns: {round(ns_hba_pr_1, 4)} - HBA_as3: {round(stats['hba_mean'][17], 4)}\n\
                HF1_ns: {round(ns_hf1_pr_1, 4)} - HF1_as3: {round(stats['hf1_mean'][17], 4)}\n\
                HREC_ns: {round(ns_hrec_pr_1, 4)} - HREC_as3: {round(stats['hrec_mean'][17], 4)}\n\
                HPRE_ns: {round(ns_hpre_pr_1, 4)} - HPRE_as3: {round(stats['hpre_mean'][17], 4)}\n\
                HFPR_ns: {round(ns_hfpr_pr_1, 4)} - HFPR_as3: {round(stats['hfpr_mean'][17], 4)}\n\
                ratio = {round(stats['sampled_mean'][17] / ns_sampled_pkt_pr_1, 4)}"
        )
    
    return

def compute_ml_metric(tp, fp, fn, tn, sampled):

    total = tp + fp + fn + tn

    accuracy = ((tp + tn) / total) if total > 0 else 0.0001

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0001

    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0001

    specificity = (tn / (tn + fp)) if (tn + fp) > 0 else 0.0001

    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0001

    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0001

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

def plot_metrics(a, ebpf, iterations):

    if ebpf == "yes":
        df = pd.read_csv(str(Path(ATTACKS[a]["outcome_ebpf"]).expanduser()))
    else:
        df = pd.read_csv(str(Path(ATTACKS[a]["outcome"]).expanduser()))

    policies = {
        "NS": {
            "sampled_pkt": "ns_sampled_pkt",
            "hba": "ns_hba",
            "hf1": "ns_hf1",
            "hacc": "ns_hacc",
            "hrec": "ns_hrec",
            "hpre": "ns_hpre",
            "hfpr": "ns_hfpr",
            "marker": "o",
            "linestyle": "-",
            "linewidth":2,
            "color": "#0B84FF"
        },
        "FS": {
            "sampled_pkt": "fs_sampled_pkt",
            "hba": "fs_hba",
            "hf1": "fs_hf1",
            "hacc": "fs_hacc",
            "hrec": "fs_hrec",
            "hpre": "fs_hpre",
            "hfpr": "fs_hfpr",
            "marker": "s",
            "linestyle": "-",
            "linewidth":2,
            "color": "#FB1745",
        },
        #"AS3 α=0.5": {
        #    "sampled_pkt": "as3_05_sampled_pkt",
        #    "hba": "as3_05_hba",
        #    "hf1": "as3_05_hf1",
        #    "hacc": "as3_05_hacc",
        #    "hrec": "as3_05_hrec",
        #    "hpre": "as3_05_hpre",
        #    "hfpr": "as3_05_hfpr",
        #    "marker": "x",
        #    "linestyle": "-",
        #    "linewidth": 2,
        #    "color": "#BDAB05"
        #},
        "AS": {
            "sampled_pkt": "as3_exp_1_sampled_pkt",
            "hba": "as3_exp_1_hba",
            "hf1": "as3_exp_1_hf1",
            "hacc": "as3_exp_1_hacc",
            "hrec": "as3_exp_1_hrec",
            "hpre": "as3_exp_1_hpre",
            "hfpr": "as3_exp_1_hfpr",
            "marker": "*",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#DA1414"
        },
        "AS3 exp α=5": {
            "sampled_pkt": "as3_exp_5_sampled_pkt",
            "hba": "as3_exp_5_hba",
            "hf1": "as3_exp_5_hf1",
            "hacc": "as3_exp_5_hacc",
            "hrec": "as3_exp_5_hrec",
            "hpre": "as3_exp_5_hpre",
            "hfpr": "as3_exp_5_hfpr",
            "marker": ".",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#A511CE"
        },
        "AS3 exp α=10": {
            "sampled_pkt": "as3_exp_10_sampled_pkt",
            "hba": "as3_exp_10_hba",
            "hf1": "as3_exp_10_hf1",
            "hacc": "as3_exp_10_hacc",
            "hrec": "as3_exp_10_hrec",
            "hpre": "as3_exp_10_hpre",
            "hfpr": "as3_exp_10_hfpr",
            "marker": "^",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#34C759"
        },
        #amp_exp
        "AS3 α=5": {
            "sampled_pkt": "as3_amp_exp_5_sampled_pkt",
            "hba": "as3_amp_exp_5_hba",
            "hf1": "as3_amp_exp_5_hf1",
            "hacc": "as3_amp_exp_5_hacc",
            "hrec": "as3_amp_exp_5_hrec",
            "hpre": "as3_amp_exp_5_hpre",
            "hfpr": "as3_amp_exp_5_hfpr",
            "marker": ".",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#A511CE"
        },
        # amp_exp
        "AS3 α=10": {
            "sampled_pkt": "as3_amp_exp_10_sampled_pkt",
            "hba": "as3_amp_exp_10_hba",
            "hf1": "as3_amp_exp_10_hf1",
            "hacc": "as3_amp_exp_10_hacc",
            "hrec": "as3_amp_exp_10_hrec",
            "hpre": "as3_amp_exp_10_hpre",
            "hfpr": "as3_amp_exp_10_hfpr",
            "marker": "^",
            "linestyle": "-",
            "linewidth": 2,
            "color": "#34C759"
        },
    }

    #plot.figure(figsize=(10, 6))
    
    plt.rcParams.update({"font.size": 18})

    for metric in ["hba", "hf1", "hacc", "hrec", "hpre", "hfpr"]:

        fig, ax = plt.subplots(figsize=(12,7))

        for name, config in policies.items():

            if name in ["NS", "FS", "AS3 α=10"]:
                stats = (
                    df.groupby("rate")
                    .agg(
                        sampled_mean=(config["sampled_pkt"], "mean"),
                        sampled_std=(config["sampled_pkt"], "std"),
                        metric_mean=(config[f"{metric}"], "mean"),
                        metric_std=(config[f"{metric}"], "std"),
                    )
                    .reset_index()
                )

                ax.errorbar(
                    stats["sampled_mean"],
                    stats["metric_mean"],
                    xerr=stats["sampled_std"],
                    yerr=stats["metric_std"],
                    marker=config["marker"],
                    capsize=3,
                    linewidth=1.5,
                    label=name,
                )

                print(f"{a} - {name}")
                rates = RATES
                for i, r in enumerate(rates):
                    print(f"{r}- {metric.upper()}: {round(stats['metric_mean'][i], 4)} +- {round(stats['metric_std'][i], 4)} - APS: {round(stats["sampled_mean"][i], 4)} +- {round(stats["sampled_std"][i], 4)}")

        plt.xscale("log")
        ax.tick_params(axis="both", labelsize=16)
        ax.grid(True, linestyle="--", alpha=0.4)
        #plt.grid(True, alpha=0.3, linestyle=":", color="gray")
        ax.legend(framealpha=1, facecolor="white", edgecolor="lightgray", fontsize=14, loc="upper left")
        plt.ylim(0, 1)
        plt.xlim(left=1)
        plt.tight_layout()
        plt.show()

        print("Saving plot...")
        if ebpf == "yes":
            plt.savefig(str(Path(f"~/knad_final/{a}/{a}_{metric}_it_{iterations}_ebpf.pdf").expanduser()), bbox_inches="tight", pad_inches=0.02)
        else:
            plt.savefig(str(Path(f"~/knad_final/{a}/{a}_{metric}_it_{iterations}.pdf").expanduser()), bbox_inches="tight", pad_inches=0.02)
        plt.close()

    return

def compute_outcomes(a, ebpf, iterations):

    csv_outcome = []

    if ebpf == "yes":
        p = str(Path(ATTACKS[a]["metrics_ebpf"]).expanduser())
    else:
        p = str(Path(ATTACKS[a]["metrics"]).expanduser())

    with open(p, "r", newline="") as csvfile:

        reader = csv.DictReader(csvfile)

        for row in reader:

            rate = float(row["rate"])
            iteration = int(row["iteration"])

            result = {
                "rate": rate,
                "iteration": iteration,
            }

            for policy in ["ns", "fs", "as3_exp_1", "as3_exp_5", "as3_exp_10", "as3_amp_exp_5", "as3_amp_exp_10"]:

                for level in ["pkt", "flow"]:

                    tp = int(row[f"{policy}_tp_{level}"])
                    fp = int(row[f"{policy}_fp_{level}"])
                    fn = int(row[f"{policy}_fn_{level}"])
                    tn = int(row[f"{policy}_tn_{level}"])
                    sampled = int(row[f"{policy}_sampled_{level}_count"])

                    metrics = compute_ml_metric(tp, fp, fn, tn, sampled)

                    for metric, value in metrics.items():
                        result[f"{policy}_{metric}_{level}"] = round(value, 4) if metric != "sampled" else value

                result[f"{policy}_hba"] = round( 2 * result[f"{policy}_ba_pkt"] * result[f"{policy}_ba_flow"] / (result[f"{policy}_ba_pkt"] + result[f"{policy}_ba_flow"]), 4)
                result[f"{policy}_hrec"] = round( 2 * result[f"{policy}_rec_pkt"] * result[f"{policy}_rec_flow"] / ((result[f"{policy}_rec_pkt"] + result[f"{policy}_rec_flow"]) if (result[f"{policy}_rec_pkt"] + result[f"{policy}_rec_flow"]) > 0 else 0.0001 ), 4)
                result[f"{policy}_hpre"] = round( 2 * result[f"{policy}_pre_pkt"] * result[f"{policy}_pre_flow"] / ((result[f"{policy}_pre_pkt"] + result[f"{policy}_pre_flow"]) if result[f"{policy}_pre_pkt"] + result[f"{policy}_pre_flow"] > 0 else 0.0001 ), 4)
                result[f"{policy}_hacc"] = round( 2 * result[f"{policy}_acc_pkt"] * result[f"{policy}_acc_flow"] / ((result[f"{policy}_acc_pkt"] + result[f"{policy}_acc_flow"]) if result[f"{policy}_acc_pkt"] + result[f"{policy}_acc_flow"] > 0 else 0.0001 ), 4)
                result[f"{policy}_hf1"] = round( 2 * result[f"{policy}_f1_pkt"] * result[f"{policy}_f1_flow"] / ((result[f"{policy}_f1_pkt"] + result[f"{policy}_f1_flow"]) if result[f"{policy}_f1_pkt"] + result[f"{policy}_f1_flow"] > 0 else 0.0001 ), 4)
                result[f"{policy}_hfpr"] = round( 2 * result[f"{policy}_fpr_pkt"] * result[f"{policy}_fpr_flow"] / ((result[f"{policy}_fpr_pkt"] + result[f"{policy}_fpr_flow"]) if result[f"{policy}_fpr_pkt"] + result[f"{policy}_fpr_flow"] > 0 else 0.0001), 4)
            
            csv_outcome.append(result)


    print("Writing the outcomes...")

    if ebpf == "yes":
        pp = str(Path(f"~/knad_final/{a}/{a}_outcome_it_{iterations}_ebpf.csv").expanduser())
    else:
        pp = str(Path(f"~/knad_final/{a}/{a}_outcome_it_{iterations}.csv").expanduser())
    with open(pp, "w", newline="") as csvfile:

        fieldnames = list(csv_outcome[0].keys())
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_outcome)

def secure_division(a,b):
        return round(a/b,4) if b != 0 else 10

def similarity_function_problem(a, ebpf, iterations):

    for a in ATTACKS:

        if ebpf == "yes":
            p = str(Path(ATTACKS[a]["outcome_ebpf"]).expanduser())
        else:
            p = str(Path(ATTACKS[a]["outcome"]).expanduser())

        G = {}
        delta_HBA = {}
        G_det = {}

        G_mean = {}
        delta_HBA_mean = {}
        G_det_mean = {}

        G_std = {}
        delta_HBA_std = {}
        G_det_std = {}

        for rate in RATES:

            G[rate] = {}
            delta_HBA[rate] = {}
            G_det[rate] = {}

            G_mean[rate] = {}
            delta_HBA_mean[rate] = {}
            G_det_mean[rate] = {}
            G_std[rate] = {}
            delta_HBA_std[rate] = {}
            G_det_std[rate] = {}

            for it in range(iterations):

                G[rate][it] = {}
                delta_HBA[rate][it] = {}
                G_det[rate][it] = {}

        with open(p, "r", newline="") as csvfile:
        
            reader = csv.DictReader(csvfile)

            for row in reader:

                rate = float(row["rate"])
                iteration = int(row["iteration"])

                result = {
                    "rate": rate,
                    "iteration": iteration,
                }

                for policy in ["as3_exp_1", "as3_exp_5", "as3_exp_10", "as3_amp_exp_5", "as3_amp_exp_10"]:

                    for ml_metric in ["hba", "hf1", "hacc", "hrec", "hpre", "hfpr", "sampled_pkt", "sampled_flow"]:

                        v = float(row[f"{policy}_{ml_metric}"])
                        result[f"{policy}_{ml_metric}"] = v

                G[rate][iteration]["as3_exp_5"] = 1 - secure_division(result["as3_exp_5_sampled_pkt"], result["as3_exp_1_sampled_pkt"])
                G[rate][iteration]["as3_exp_10"] = 1 - secure_division(result["as3_exp_10_sampled_pkt"], result["as3_exp_1_sampled_pkt"])
                G[rate][iteration]["as3_amp_exp_5"] = 1 - secure_division(result["as3_amp_exp_5_sampled_pkt"], result["as3_exp_1_sampled_pkt"])
                G[rate][iteration]["as3_amp_exp_10"] = 1 - secure_division(result["as3_amp_exp_10_sampled_pkt"], result["as3_exp_1_sampled_pkt"])
                
                delta_HBA[rate][iteration]["as3_exp_5"] = result["as3_exp_5_hba"] - result["as3_exp_1_hba"]
                delta_HBA[rate][iteration]["as3_exp_10"] = result["as3_exp_10_hba"] - result["as3_exp_1_hba"]
                delta_HBA[rate][iteration]["as3_amp_exp_5"] = result["as3_amp_exp_5_hba"] - result["as3_exp_1_hba"]
                delta_HBA[rate][iteration]["as3_amp_exp_10"] = result["as3_amp_exp_10_hba"] - result["as3_exp_1_hba"]

                G_det[rate][iteration]["as3_exp_5"] = ( (result["as3_exp_5_hba"] * result["as3_exp_1_sampled_pkt"]) / (result["as3_exp_1_hba"] * result["as3_exp_5_sampled_pkt"]) ) if result["as3_exp_1_hba"] != 0 and result["as3_exp_5_sampled_pkt"] != 0 else -1
                G_det[rate][iteration]["as3_exp_10"] = ( (result["as3_exp_10_hba"] * result["as3_exp_1_sampled_pkt"]) / (result["as3_exp_1_hba"] * result["as3_exp_10_sampled_pkt"]) ) if result["as3_exp_1_hba"] != 0 and result["as3_exp_10_sampled_pkt"] != 0 else -1
                G_det[rate][iteration]["as3_amp_exp_5"] = ( (result["as3_amp_exp_5_hba"] * result["as3_exp_1_sampled_pkt"]) / (result["as3_exp_1_hba"] * result["as3_exp_5_sampled_pkt"]) ) if result["as3_exp_1_hba"] != 0 and result["as3_exp_5_sampled_pkt"] != 0 else -1
                G_det[rate][iteration]["as3_amp_exp_10"] = ( (result["as3_amp_exp_10_hba"] * result["as3_exp_1_sampled_pkt"]) / (result["as3_exp_1_hba"] * result["as3_exp_10_sampled_pkt"]) ) if result["as3_exp_1_hba"] != 0 and result["as3_exp_10_sampled_pkt"] != 0 else -1


        amp_exp_5_count = 0
        amp_exp_10_count = 0

        for r in RATES:

            #for policy in ["as3_exp_5", "as3_exp_10", "as3_amp_exp_5", "as3_amp_exp_10"]:
            for policy in ["as3_amp_exp_5", "as3_amp_exp_10"]:

                G_mean[rate][policy] = np.mean([G[r][it][policy] for it in range(iterations)])
                G_std[rate][policy] = np.std([G[r][it][policy] for it in range(iterations)])

                delta_HBA_mean[rate][policy] = np.mean([delta_HBA[r][it][policy] for it in range(iterations)])
                delta_HBA_std[rate][policy] = np.std([delta_HBA[r][it][policy] for it in range(iterations)])

                G_det_mean[rate][policy] = np.mean([G_det[r][it][policy] for it in range(iterations)])
                G_det_std[rate][policy] = np.std([G_det[r][it][policy] for it in range(iterations)])

            epsilon = 0.03  # Maximum acceptable HBA loss

            feasible = {
                k: gain
                for k, gain in G_mean[rate].items()
                if delta_HBA_mean[rate][k] >= -epsilon and G_mean[rate][k] > 0
            }

            winner = max(feasible, key=feasible.get) if feasible else None

            if winner != None:

                if r in IMPORTANT_RATES:
                    if "5" in winner:
                        amp_exp_5_count += 1
                    else:
                        amp_exp_10_count += 1
            else:
                winner = max(G_mean[rate], key=G_mean[rate].get)
                if r == 1:
                    print(f"{a} - no feasible winner - rate: {r}")

            if r == 1:
                print(f"{a} - as3_amp_exp_5 - rate: {r} - G_mean: {round(G_mean[rate]["as3_amp_exp_5"], 4)} +- {round(G_std[rate]["as3_amp_exp_5"], 4)} - delta_HBA_mean: {round(delta_HBA_mean[rate]["as3_amp_exp_5"], 4)} +- {round(delta_HBA_std[rate]["as3_amp_exp_5"], 4)}; G_det_mean: {round(G_det_mean[rate]["as3_amp_exp_5"], 4)} +- {round(G_det_std[rate]["as3_amp_exp_5"], 4)}")
                print(f"{a} - as3_amp_exp_10 - rate: {r} - G_mean: {round(G_mean[rate]["as3_amp_exp_10"], 4)} +- {round(G_std[rate]["as3_amp_exp_10"], 4)} - delta_HBA_mean: {round(delta_HBA_mean[rate]["as3_amp_exp_10"], 4)} +- {round(delta_HBA_std[rate]["as3_amp_exp_10"], 4)}; G_det_mean: {round(G_det_mean[rate]["as3_amp_exp_10"], 4)} +- {round(G_det_std[rate]["as3_amp_exp_10"], 4)}")

                #print(f"{a} - as3_amp_exp_5 - rate: {r} - G_det_mean: {round(G_det_mean[rate]["as3_amp_exp_5"], 4)} +- {round(G_det_std[rate]["as3_amp_exp_5"], 4)}")
                #print(f"{a} - as3_amp_exp_10 - rate: {r} - G_det_mean: {round(G_det_mean[rate]["as3_amp_exp_10"], 4)} +- {round(G_det_std[rate]["as3_amp_exp_10"], 4)}")
                #print(f"{a} - as3_exp_5 - rate: {r}- G_det_mean: {round(G_det_mean[rate][winner], 4)} +- {round(G_det_std[rate][winner], 4)}")
                #print(f"{a} - as3_exp_10 - rate: {r}- G_det_mean: {round(G_det_mean[rate][winner], 4)} +- {round(G_det_std[rate][winner], 4)}")
            #print(f"{a} - rate: {r} - winner: {"as3_amp_exp_10"} - G_det: {round(G_det[rate][winner], 4)}")
        pp = "amp_exp_5" if amp_exp_5_count > amp_exp_10_count else "amp_exp_10"
        #print(f"{a} - overall presence is {pp}")

    return

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)
    parser.add_argument("--ebpf", "-e", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        #compute_outcomes(args.attack, args.ebpf, iterations=10)
        #plot_metrics(args.attack, args.ebpf, iterations=10)
        #similarity_function_problem(args.attack, args.ebpf, iterations=10)
        #operation_problem(args.attack, args.ebpf)
    else:
        print("error...")

    return

if __name__ == "__main__":
    main()