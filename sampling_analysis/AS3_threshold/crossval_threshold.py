import argparse
from pathlib import Path
import pandas as pd
import numpy as np

from pathlib import Path
from collections import defaultdict
from decimal import Decimal
import csv
import statistics

ATTACKS = {
    "active_wiretap": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/active_wiretap_result_thresholds.csv",
    },
    "arp_mitm": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/arp_mitm_result_thresholds.csv",
    },
    "fuzzing": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/fuzzing_result_thresholds.csv",
    },
    "mirai_botnet": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/mirai_botnet_result_thresholds.csv",
    },
    "os_scan": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/os_scan_result_thresholds.csv",
    },
    "ssdp_flood": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/ssdp_flood_result_thresholds.csv",
    },
    "ssl_renegotiation": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/ssl_renegotiation_result_thresholds.csv",
    },
    "syn_dos": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/syn_dos_result_thresholds.csv",
    },
    "video_injection": {
        "th_result": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/video_injection_result_thresholds.csv",
    }
}

THRESHOLDS = [0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.275, 0.3, 0.325, 0.35, 0.375, 0.4, 0.425, 0.45, 0.475, 0.5]

def calculate_ba(tp, fn, tn, fp):
    recall = tp / (tp + fn)
    specificity = (tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    return (recall + specificity) / 2


def calculate_hba(row):
    ba_pkt = calculate_ba(
        int(row["tp"]),
        int(row["fn"]),
        int(row["tn"]),
        int(row["fp"])
    )

    ba_flow = calculate_ba(
        int(row["tp_flow"]),
        int(row["fn_flow"]),
        int(row["tn_flow"]),
        int(row["fp_flow"])
    )

    if ba_pkt + ba_flow == 0:
        return 0.0

    return 2 * ba_pkt * ba_flow / (ba_pkt + ba_flow)


def load_attack(csv_path):
    # One CSV corresponds to one attack.
    scores = defaultdict(list)

    with open(csv_path, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            tau = Decimal(row["tau"])
            hba = calculate_hba(row)

            scores[tau].append(hba)

    # Average independent repetitions at each threshold.
    return {
        tau: statistics.mean(values)
        for tau, values in scores.items()
    }

THRESHOLDS = [0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.275, 0.3, 0.325, 0.35, 0.375, 0.4, 0.425, 0.45, 0.475, 0.5]

def run_loao():
    # Read each CSV independently; never fuse source files.
    attacks = {}

    for a in ATTACKS:
        attacks[a] = {}
        with open(str(Path(ATTACKS[a]["th_result"]).expanduser()), newline="") as file:
            
            reader = csv.DictReader(file)

            for row in reader:
                
                tau = float(row["threshold"])
                attacks[a][tau] = calculate_hba(row)

    if len(attacks) != 9:
        raise ValueError("Expected exactly 9 attack CSVs")

    attack_names = list(ATTACKS.keys())

    for test_attack in attacks:

        train_attacks = [
            attack for attack in attack_names
            if attack != test_attack
        ]

        # Selection uses ONLY the eight training attacks.
        training_hba = {
            tau: statistics.mean(
                attacks[attack][tau]
                for attack in train_attacks
            )
            for tau in THRESHOLDS
        }

        # Maximize average HBA over the training attacks.
        # Smallest threshold breaks ties.
        best_tau = min(
            THRESHOLDS,
            key=lambda t: (-training_hba[t], t)
        )

        # Evaluate the selected threshold on held-out attack.
        test_hba = attacks[test_attack][best_tau]

        # Oracle is for comparison only, not threshold selection.
        oracle_tau = min(
            THRESHOLDS,
            key=lambda t: (-attacks[test_attack][t], t)
        )
        oracle_hba = attacks[test_attack][oracle_tau]

        print(f"Attack: {test_attack}")
        print(f"best_tau: {float(best_tau)} - test_hba: {round(test_hba, 4)} - oracle_tau: {float(oracle_tau)} - oracle_hba: {round(oracle_hba, 4)} hba_gap: {round(oracle_hba - test_hba, 4)}")

    return 


if __name__ == "__main__":

    run_loao()
