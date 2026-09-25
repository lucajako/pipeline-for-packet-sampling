import pandas as pd
from pathlib import Path
import numpy as np

ATTACKS = {
    "active_wiretap": {
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/active_wiretap_per_flow_TL.csv",
        "tl": "~/knad/Active Wiretap/active_wiretap_TL.csv",
    },
    "arp_mitm": {
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/arp_mitm_per_flow_TL.csv",
        "tl": "~/knad/ARP MitM/arp_mitm_TL.csv",
    },
    "mirai_botnet": {
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/mirai_botnet_per_flow_TL.csv",
        "tl": "~/knad/Mirai Botnet_no_cdp/mirai_labels.csv",
    },
    "ssdp_flood": {
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/ssdp_flood_per_flow_TL.csv",
        "tl": "~/knad/SSDP Flood/ssdp_flood_TL.csv",
    }
}

def analyze_dataset():
   
    for a in ATTACKS:
        benign_packets = 0
        malicious_packets = 0
        benign_flows = 0
        malicious_flows = 0
        
        tl = pd.read_csv(str(Path(ATTACKS[a]["tl"]).expanduser()))["True Labels"].to_numpy()
        tl_flow = pd.read_csv(str(Path(ATTACKS[a]["tl_flow"]).expanduser()))["label"].to_numpy()

        malicious_flows = np.sum(tl_flow)
        benign_flows = len(tl_flow) - malicious_flows

        malicious_packets = np.sum(tl)
        benign_packets = len(tl) - malicious_packets
        
        print(f"Attack: {a}")
        print(f"MP: {malicious_packets}, BP: {benign_packets}, Tot: {benign_packets + malicious_packets}")
        print(f"MF: {malicious_flows}, BF: {benign_flows}, Tot: {benign_flows + malicious_flows}\n")

    return

def main():

    analyze_dataset()
    return

if __name__ == "__main__":
    main()