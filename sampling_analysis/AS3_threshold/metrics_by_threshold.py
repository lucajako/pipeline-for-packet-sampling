import argparse
from pathlib import Path
import pandas as pd
import numpy as np

ATTACKS = {
    "active_wiretap": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/active_wiretap_flow_labels_hamming.csv"
    },
    "arp_mitm": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/arp_mitm_flow_labels_hamming.csv"
    },
    "fuzzing": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/fuzzing_flow_labels_hamming.csv"
    },
    "mirai_botnet": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/mirai_botnet_flow_labels_hamming.csv"
    },
    "os_scan": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/os_scan_flow_labels_hamming.csv"
    },
    "ssdp_flood": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/ssdp_flood_flow_labels_hamming.csv"
    },
    "ssl_renegotation": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/ssl_renegotation_flow_labels_hamming.csv"
    },
    "syn_dos": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/syn_dos_flow_labels_hamming.csv"
    },
    "video_injection": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/video_injection_flow_labels_hamming.csv"
    }
}

THRESHOLDS = [0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.275, 0.3, 0.325, 0.35, 0.375, 0.4, 0.425, 0.45, 0.475, 0.5]

def compute_metrics_by_threshold(a):

    flows_labels_hammings = pd.read_csv(str(Path(ATTACKS[a]["flow_labels_hamming_path"]).expanduser()))

    flow_ids = flows_labels_hammings["flow_id"]
    labels = flows_labels_hammings["label"]
    hamming_distance = flows_labels_hammings["hamming_distance"]

    #per_flow_true_label = pd.read_csv(str(Path(ATTACKS[a]["per_flow_tl_path"]).expanduser()))
    #per_flow_flow_ids = per_flow_true_labels["flow_id"]
    #per_flow_labels = per_flow_true_labels["label"]

    outcomes = {}

    for th in THRESHOLDS:

        threshold_labels = (hamming_distance >= th)

        tp = np.sum(threshold_labels == 1 & labels == 1)
        fp = np.sum(threshold_labels == 1 & labels == 0)
        fn = np.sum(threshold_labels == 0 & labels == 1)
        tn = np.sum(threshold_labels == 0 & labels == 0)

        unique_flow_ids = list(dict.fromkeys( flow_id for flow_id in flow_ids if flow_id is not None))

        tp_flow = 0
        tn_flow = 0
        fn_flow = 0
        fp_flow = 0

        for ufi in unique_flow_ids:
            index = np.where(flow_ids == ufi)[0][0]
            th_pred = threshold_labels[index]

            #per_flow_index = np.where(per_flow_flow_ids == ufi)[0][0]
            #flow_label = per_flow_labels[per_flow_index]
            flow_label = 0

            if th_pred and flow_label:
                tp_flow += 1
            elif th_pred and not flow_label:
                fp_flow += 1
            elif not th_pred and flow_label:
                fn_flow += 1
            else:
                tn_flow += 1

        outcomes[th] = {tn, tp, fn, fp, tn_flow, tp_flow, fn_flow, fp_flow}

    # saving in a final csv

    return

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        compute_metrics_by_threshold(args.attack)
    else:
        print("error...")

    return

if __name__ == "__main__":
    main()