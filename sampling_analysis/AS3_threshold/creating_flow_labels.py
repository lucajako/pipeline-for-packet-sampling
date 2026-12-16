from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ARP, ICMP
import pandas as pd
from pathlib import Path
import argparse
from scapy.utils import PcapReader

'''
Associate at each packet flow_id its true label
'''

ATTACKS = {
    "active_wiretap": {
        "pcap_path": "~/knad/Active Wiretap/Active_Wiretap_pcap.pcapng",
        "true_labels_path": "~/knad/Active Wiretap/active_wiretap_TL.csv"
    },
    "arp_mitm": {
        "pcap_path": "~/knad/ARP MitM/ARP_MitM_pcap.pcapng",
        "true_labels_path": "~/knad/ARP MitM/arp_mitm_TL.csv"
    },
    "fuzzing": {
        "pcap_path": "~/knad/Fuzzing/Fuzzing_pcap.pcapng",
        "true_labels_path": "~/knad/Fuzzing/fuzzing_TL.csv"
    },
    "mirai_botnet": {
        "pcap_path": "~/knad/Mirai Botnet_no_cdp/MIrai_pcap_no_cdp_final.pcap",
        "true_labels_path": "~/knad/Mirai Botnet_no_cdp/mirai_labels.csv"
    },
    "os_scan": {
        "pcap_path": "~/knad/OS Scan/OS_Scan_pcap.pcapng",
        "true_labels_path": "~/knad/OS Scan/os_scan_TL.csv"
    },
    "ssdp_flood": {
        "pcap_path": "~/knad/SSDP Flood/SSDP_Flood_pcap.pcap",
        "true_labels_path": "~/knad/SSDP Flood/ssdp_flood_TL.csv"
    },
    "ssl_renegotiation": {
        "pcap_path": "~/knad/SSL Renegotiation/SSL_Renegotiation_pcap.pcap",
        "true_labels_path": "~/knad/SSL Renegotiation/ssl_renegotiation_TL.csv"
    },
    "syn_dos": {
        "pcap_path": "~/knad/SYN DoS/SYN_DoS_pcap.pcap",
        "true_labels_path": "~/knad/SYN DoS/syn_dos_TL.csv"
    },
    "video_injection": {
        "pcap_path": "~/knad/Video Injection/Video_Injection_pcap.pcapng",
        "true_labels_path": "~/knad/Video Injection/video_injection_TL.csv"
    }
}

# we follow the flowID format used in Kitsune: src_ip, src_port, dst_ip, dst_port
# and this flow parser is based on the one used in Kitsune
def get_flow_id(pkt):

    src_ip = None
    dst_ip = None
    src_port = 0
    dst_port = 0
    
    if IP in pkt:
        # IPv4
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
    elif IPv6 in pkt:
        # IPv6
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst
    else:
        # no IP
        src_ip = ""
        dst_ip = ""

    if TCP in pkt:
        # TCP proto
        src_proto = int(pkt[TCP].sport)
        dst_proto = int(pkt[TCP].dport)
    elif UDP in pkt:
        # UDP proto
        src_proto = int(pkt[UDP].sport)
        dst_proto = int(pkt[UDP].dport)
    else:
        # no relevant transport layer
        src_proto = 0
        dst_proto = 0

    # collect MAC addresses
    src_mac = pkt.src
    dst_mac = pkt.dst

    # in case of no transport layer
    if src_proto == 0:

        # ARP proto
        if ARP in pkt:
            src_proto = "arp"
            dst_proto = "arp"

            src_ip = pkt[ARP].psrc
            dst_ip = pkt[ARP].pdst

        # IPv4 ICMP proto
        elif ICMP in pkt:
            src_proto = "icmp"
            dst_proto = "icmp"

        # No IP and no known higher-level protocol:
        # MAC addresses as IPs
        else:
            src_ip = src_mac
            dst_ip = dst_mac

    return str(src_ip) + ":" + str(src_proto) + "_" + str(dst_ip) + ":" + str(dst_proto)


# 
def create_flow_labels(a):
    pcap_path = str(Path(ATTACKS[a]["pcap_path"]).expanduser())
    true_labels_path = str(Path(ATTACKS[a]["true_labels_path"]).expanduser())

    print(f"Reading ground truth for {a}")

    # groundtruth as a numpy array
    true_labels = pd.read_csv( true_labels_path, usecols=["True Labels"])["True Labels"].to_numpy()

    print(f"Processing packets for {a}")

    data = []

    # pcap and true labels are aligned by default
    with PcapReader(pcap_path) as reader:
        
        for i, pkt in enumerate(reader):

            if i % 100000 == 0:
                print(f"Processed {i} packets")

            #if i >= len(true_labels):
            #    raise ValueError("PCAP contains more packets than ground truth")

            flow_id = get_flow_id(pkt)

            if flow_id is not None:
                data.append( (flow_id, true_labels[i]) )

    packet_flow_labels = pd.DataFrame(data, columns=["flow_id", "label"])

    output_dir = str(Path(f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels/{a}_flow_labels.csv").expanduser())
    
    print(f"Writing flow labels for {a} attack to {output_dir}")
    packet_flow_labels.to_csv(output_dir, index=False)

    return


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:

        print(f"Analyzing dataset: {args.attack}\n")
        create_flow_labels(args.attack)
        
    else:
        print("error...write the name of a valid attack: python3 creating_flow_labels.py -a <attack_name>")

    return

if __name__ == "__main__":
    main()