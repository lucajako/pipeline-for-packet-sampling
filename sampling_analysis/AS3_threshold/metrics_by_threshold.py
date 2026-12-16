import argparse
from pathlib import Path
import pandas as pd
import numpy as np

'''
Compute prediction based on the Hamming distance 
'''

ATTACKS = {
    "active_wiretap": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/active_wiretap_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/active_wiretap_per_flow_TL.csv"
    },
    "arp_mitm": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/arp_mitm_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/arp_mitm_per_flow_TL.csv"
    },
    "fuzzing": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/fuzzing_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/fuzzing_per_flow_TL.csv"
    },
    "mirai_botnet": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/mirai_botnet_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/mirai_botnet_per_flow_TL.csv"
    },
    "os_scan": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/os_scan_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/os_scan_per_flow_TL.csv"
    },
    "ssdp_flood": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/ssdp_flood_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/ssdp_flood_per_flow_TL.csv"
    },
    "ssl_renegotiation": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/ssl_renegotiation_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/ssl_renegotiation_per_flow_TL.csv"
    },
    "syn_dos": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/syn_dos_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/syn_dos_per_flow_TL.csv"
    },
    "video_injection": {
        "flow_labels_hamming_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/video_injection_flow_labels_hamming.csv",
        "per_flow_tl_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/video_injection_per_flow_TL.csv"
    }
}

THRESHOLDS = [0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.275, 0.3, 0.325, 0.35, 0.375, 0.4, 0.425, 0.45, 0.475, 0.5]

# retrieve per-packet and per-flow gt labels and hamming distance
# to measure the per-packet and per-flow prediction
def compute_metrics_by_threshold(a):

    flows_labels_hammings = pd.read_csv(str(Path(ATTACKS[a]["flow_labels_hamming_path"]).expanduser()))

    flow_ids = flows_labels_hammings["flow_id"].to_numpy()
    labels = flows_labels_hammings["label"].to_numpy()
    hamming_distance = flows_labels_hammings["hamming_distance"].to_numpy()

    per_flow_true_labels = pd.read_csv(str(Path(ATTACKS[a]["per_flow_tl_path"]).expanduser()))
    per_flow_flow_ids = per_flow_true_labels["flow_id"].to_numpy()
    per_flow_labels = per_flow_true_labels["label"].to_numpy()

    flow_true_label_dict = dict(zip(per_flow_flow_ids, per_flow_labels))
    
    unique_flow_ids = list(
        dict.fromkeys(
            flow_id for flow_id in flow_ids
            if flow_id is not None
        )
    )
    
    outcomes = []

    for th in THRESHOLDS:

        print(f"Threshold: {th}")
        print("Per-packet metrics")
        
        # packet-level predictions

        # packets malicious depending on the threshold 
        threshold_labels = hamming_distance <= th

        # remove NANs
        valid = ~np.isnan(hamming_distance)

        # GT values for packets with no null hamming distance
        true_labels = labels[valid]

        # packets with a Hamming distance minor than the current threshold
        # are considered malicious (with a Hamming distance not null)
        predictions = threshold_labels[valid]
        
        tp = np.sum((predictions == 1) & (true_labels == 1))
        fp = np.sum((predictions == 1) & (true_labels == 0))
        fn = np.sum((predictions == 0) & (true_labels == 1))
        tn = np.sum((predictions == 0) & (true_labels == 0))

        # flow-level predictions
        
        tp_flow = 0
        tn_flow = 0
        fn_flow = 0
        fp_flow = 0

        print("Per-flow metrics")

        for ufi in unique_flow_ids:

            # retrieve the indexes of packets with the current flow id
            # that have been considered for the analysis
            indexes = (flow_ids == ufi) & valid

            if not np.any(indexes):
                continue

            # if at least one 1 is found the prediction stands for malicious
            flow_pred = np.any(threshold_labels[indexes])
            
            # GT taken from our previous computed per-flow TL
            flow_label = bool(flow_true_label_dict[ufi])

            if flow_pred and flow_label:
                tp_flow += 1
            elif flow_pred and not flow_label:
                fp_flow += 1
            elif not flow_pred and flow_label:
                fn_flow += 1
            else:
                tn_flow += 1

        outcomes.append({
            "threshold": th,

            "tn": int(tn),
            "tp": int(tp),
            "fn": int(fn),
            "fp": int(fp),

            "tn_flow": tn_flow,
            "tp_flow": tp_flow,
            "fn_flow": fn_flow,
            "fp_flow": fp_flow
        })

    # saving in a final csv
    output_path = f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/{a}_result_thresholds.csv"
    print(f"Writing threshold results to {output_path}")
    pd.DataFrame(outcomes).to_csv(str(Path(output_path).expanduser()), index=False)
    
    return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        compute_metrics_by_threshold(args.attack)
    else:
        print("error...write the name of a valid attack: python3 metrics_by_threshold.py -a <attack_name>")

    return

if __name__ == "__main__":
    main()