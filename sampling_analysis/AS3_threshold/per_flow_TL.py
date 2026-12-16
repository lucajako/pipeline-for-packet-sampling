import argparse
from pathlib import Path
import pandas as pd
import numpy as np

'''
Create a per-flow groundtruth
'''

ATTACKS = {
    "active_wiretap": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/active_wiretap_flow_labels.csv"
    },
    "arp_mitm": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/arp_mitm_flow_labels.csv"
    },
    "fuzzing": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/fuzzing_flow_labels.csv"
    },
    "mirai_botnet": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/mirai_botnet_flow_labels.csv"
    },
    "os_scan": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/os_scan_flow_labels.csv"
    },
    "ssdp_flood": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/ssdp_flood_flow_labels.csv"
    },
    "ssl_renegotiation": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/ssl_renegotiation_flow_labels.csv"
    },
    "syn_dos": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/syn_dos_flow_labels.csv"
    },
    "video_injection": {
        "flow_labels_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/video_injection_flow_labels.csv"
    }
}


# collect the flows in a dictionary with their true label based on the packets true labels belonging to it
def compute_per_flow_TL(a):

    flows_labels = pd.read_csv(str(Path(ATTACKS[a]["flow_labels_path"]).expanduser()))
    
    flow_ids = np.array(flows_labels["flow_id"])
    labels = np.array(flows_labels["label"])

    flow_memory_dict = {}
    print("analysing flow by flow")

    for flow_id, label in zip(flow_ids, labels):

        if flow_id not in flow_memory_dict:
            flow_memory_dict[flow_id] = int(label)
        else:
            # maximum value between 0 (benign) and 1 (malicious)
            # the assumption is: if the flow has at least one malicious packet, it is labled as malicious
            # (same assumtion used in Kitsune)
            flow_memory_dict[flow_id] = max(flow_memory_dict[flow_id], int(label))

    flow_memory = list(flow_memory_dict.items())

    output_path = f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/{a}_per_flow_TL.csv"
    print(f"Writing per-flow TL to {output_path}")

    pd.DataFrame(flow_memory, columns=["flow_id", "label"]).to_csv(str(Path(output_path).expanduser()), index=False)

    return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        compute_per_flow_TL(args.attack)
    else:
        print("error...write the name of a valid attack: python3 per_flow_TL.py -a <attack_name>")

    return


if __name__ == "__main__":
    main()