import argparse
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

'''
Compute the best average HBA per threshold considering all attacks
(We abandoned this approach in favor of a LOO cross-validation)
'''

ATTACKS = {
    "active_wiretap": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/active_wiretap_th_metrics.csv"
    },
    "arp_mitm": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/arp_mitm_th_metrics.csv"
    },
    "fuzzing": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/fuzzing_th_metrics.csv"
    },
    "mirai_botnet": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/mirai_botnet_th_metrics.csv"
    },
    "os_scan": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/os_scan_th_metrics.csv"
    },
    "ssdp_flood": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/ssdp_flood_th_metrics.csv"
    },
    "ssl_renegotiation": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/ssl_renegotiation_th_metrics.csv"
    },
    "syn_dos": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/syn_dos_th_metrics.csv"
    },
    "video_injection": {
        "metrics_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/video_injection_th_metrics.csv"
    }
}

def print_best_hba_per_attack():
    hba_best = {}

    for a in enumerate(ATTACKS):

        df = pd.read_csv(str(Path(ATTACKS[a]["metrics_path"]).expanduser()))

        th = df["threshold"].to_numpy()
        hba = df["harmonic_balanced_accuracy"].to_numpy()

        max_hba = np.max(hba)
        idx = np.where(hba == max_hba)[0][0]
        th_best = th[idx]
        hba_best[a] = (th_best, max_hba)
        print(f"{a}: threshold = {th[idx]}, hba = {max_hba}")

    return

def print_avg_hba_per_threshold():

    all_results = []

    for attack, info in ATTACKS.items():

        df = pd.read_csv(Path(info["metrics_path"]).expanduser())

        tmp = df[["threshold", "harmonic_balanced_accuracy"]].copy()

        tmp["attack"] = attack

        all_results.append(tmp)

    results = pd.concat(all_results,ignore_index=True)

    print(results)
    summary = (results.groupby("threshold")["harmonic_balanced_accuracy"].agg(score="mean",std="std",minimum="min").reset_index())

    best_idx = summary["score"].idxmax()

    best_threshold = summary.loc[best_idx,"threshold"]

    best_score = summary.loc[best_idx,"score"]

    print("\nAverage harmonic balanced accuracy per threshold:\n")

    for _, row in summary.iterrows():
        print(
            f"Threshold = {row['threshold']:.4f} | "
            f"Avg HBA = {row['score']:.4f}"
        )

    print("\nBest threshold:")
    print(
        f"Threshold = {best_threshold:.4f} | "
        f"Avg HBA = {best_score:.4f}"
    )

    best_threshold_results = results[
        np.isclose(
            results["threshold"],
            best_threshold
        )
    ]

    print(
        "\nHarmonic balanced accuracy per attack "
        f"at threshold {best_threshold:.4f}:\n"
    )

    for _, row in best_threshold_results.iterrows():
        print(
            f"{row['attack']}: "
            f"{row['harmonic_balanced_accuracy']:.4f}"
        )

    return 

def main():
    print_best_hba_per_attack()
    print_avg_hba_per_threshold()

if __name__ == "__main__":
    main()