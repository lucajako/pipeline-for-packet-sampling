import argparse

import pandas as pd
from pathlib import Path
import numpy as np
import csv
from dataclasses import dataclass, field
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, Ether, ICMP, ARP

'''
Examine Kitsune's dataset to understand its composition better
'''

ATTACKS = {
    "active_wiretap": {
        "pcap": "~/knad_final/active_wiretap/active_wiretap.pcapng",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/active_wiretap_per_flow_TL.csv",
        "tl": "~/knad/Active Wiretap/active_wiretap_TL.csv",
    },
    "arp_mitm": {
        "pcap": "~/knad_final/arp_mitm/arp_mitm.pcapng",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/arp_mitm_per_flow_TL.csv",
        "tl": "~/knad/ARP MitM/arp_mitm_TL.csv",
    },
    "fuzzing": {
        "pcap": "~/knad_final/fuzzing/fuzzing.pcapng",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/fuzzing_per_flow_TL.csv",
        "tl": "~/knad/Fuzzing/fuzzing_TL.csv",
    },
    "mirai_botnet": {
        "pcap": "~/knad_final/mirai_botnet/mirai_botnet_no_cdp.pcap",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/mirai_botnet_per_flow_TL.csv",
        "tl": "~/knad/Mirai Botnet_no_cdp/mirai_labels.csv",
    },
    "os_scan": {
        "pcap": "~/knad_final/os_scan/os_scan.pcapng",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/os_scan_per_flow_TL.csv",
        "tl": "~/knad/OS Scan/os_scan_TL.csv",
    },
    "ssdp_flood": {
        "pcap": "~/knad_final/ssdp_flood/ssdp_flood.pcap",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/ssdp_flood_per_flow_TL.csv",
        "tl": "~/knad/SSDP Flood/ssdp_flood_TL.csv",
    },
    "ssl_renegotiation": {
        "pcap": "~/knad_final/ssl_renegotiation/ssl_renegotiation.pcap",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/ssl_renegotiation_per_flow_TL.csv",
        "tl": "~/knad/SSL Renegotiation/ssl_renegotiation_TL.csv",
    },
    "syn_dos": {
        "pcap": "~/knad_final/syn_dos/syn_dos.pcap",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/syn_dos_per_flow_TL.csv",
        "tl": "~/knad/SYN DoS/syn_dos_TL.csv",
    },
    "video_injection": {
        "pcap": "~/knad_final/video_injection/video_injection.pcapng",
        "tl_flow": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/per_flow_TL/video_injection_per_flow_TL.csv",
        "tl": "~/knad/Video Injection/video_injection_TL.csv",
    },
}

# Retrieve malicious and benign packets/flows for an attack
def analyze_dataset(a):
   
    benign_packets = 0
    malicious_packets = 0
    benign_flows = 0
    malicious_flows = 0

    # only the per-packets labels
    tl = pd.read_csv(str(Path(ATTACKS[a]["tl"]).expanduser()))["True Labels"].to_numpy()
    # only the per-flow labels
    tl_flow = pd.read_csv(str(Path(ATTACKS[a]["tl_flow"]).expanduser()))["label"].to_numpy()

    # how many malicious and benign flows
    malicious_flows = np.sum(tl_flow)
    benign_flows = len(tl_flow) - malicious_flows

    # how many malicious and benign packets
    malicious_packets = np.sum(tl)
    benign_packets = len(tl) - malicious_packets
    
    print(f"Attack: {a}")
    print(f"MP: {malicious_packets}, BP: {benign_packets}, Tot: {benign_packets + malicious_packets}")
    print(f"MF: {malicious_flows}, BF: {benign_flows}, Tot: {benign_flows + malicious_flows}\n")

    return


# Maintain the state of the current attack related to the intra-arrival packet time 
@dataclass
class TemporalStats:
    packets: int = 0

    first_ts: float | None = None
    last_ts: float | None = None

    iat_sum: float = 0.0
    iat_count: int = 0

    def update(self, ts: float):
        if self.first_ts is None:
            self.first_ts = ts
            self.last_ts = ts
            self.packets = 1
            return

        # Intra-arrival time with respect to the previous packet
        # belonging to this same category in this same flow.
        iat = ts - self.last_ts

        self.iat_sum += iat
        self.iat_count += 1

        self.last_ts = ts
        self.packets += 1

    @property
    def lifetime(self):
        if self.first_ts is None:
            return None

        return self.last_ts - self.first_ts

    @property
    def avg_iat(self):
        if self.iat_count == 0:
            return None

        return self.iat_sum / self.iat_count


# Store the flow composition
@dataclass
class FlowStats:
    total: TemporalStats = field(default_factory=TemporalStats)
    benign: TemporalStats = field(default_factory=TemporalStats)
    malicious: TemporalStats = field(default_factory=TemporalStats)

    def update(self, ts: float, label: int):
        # All packets
        self.total.update(ts)

        # Packet class
        if label == 0:
            self.benign.update(ts)
        else:
            self.malicious.update(ts)

# Follow the flowID format used in Kitsune: src_ip, src_port, dst_ip, dst_port
# Same behaviour of Kitsune flow id parser
def get_flow_id(pkt):

    src_ip = None
    dst_ip = None
    src_port = 0
    dst_port = 0
    
    # IPv4

    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

    elif IPv6 in pkt:
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst

    else:
        src_ip = ""
        dst_ip = ""

    if TCP in pkt:
        src_proto = int(pkt[TCP].sport)
        dst_proto = int(pkt[TCP].dport)

    elif UDP in pkt:
        src_proto = int(pkt[UDP].sport)
        dst_proto = int(pkt[UDP].dport)

    else:
        src_proto = 0
        dst_proto = 0

    try:
        src_mac = pkt.src
        dst_mac = pkt.dst

    except AttributeError:
        return None

    if src_proto == 0:

        # ARP
        if ARP in pkt:
            src_proto = "arp"
            dst_proto = "arp"

            src_ip = pkt[ARP].psrc
            dst_ip = pkt[ARP].pdst

        # IPv4 ICMP
        elif ICMP in pkt:
            src_proto = "icmp"
            dst_proto = "icmp"

        # No IP and no known higher-level protocol:
        # MAC addresses as in Kitsune
        else:
            src_ip = src_mac
            dst_ip = dst_mac

    return str(src_ip) + ":" + str(src_proto) + "_" + str(dst_ip) + ":" + str(dst_proto)


# Average intra arrival time
def aggregate_iat(flows, category):

    total_iat = 0.0
    total_intervals = 0

    for flow in flows.values():

        stats = getattr(flow, category)

        total_iat += stats.iat_sum
        total_intervals += stats.iat_count

    if total_intervals == 0:
        return None

    return total_iat / total_intervals


# Print the average IAT, composition of flows, 
def print_summary(attack_name, flows, total_packets, ignored_packets):

    print(f"\n=== {attack_name.upper()} ===")

    avg_total = aggregate_iat(flows, "total")
    avg_benign = aggregate_iat(flows, "benign")
    avg_malicious = aggregate_iat(flows, "malicious")

    total_flows = len(flows)

    mixed_flows = sum(
        1 for f in flows.values()
        if f.benign.packets > 0 and f.malicious.packets > 0
    )

    pure_benign_flows = sum(
        1 for f in flows.values()
        if f.benign.packets > 0 and f.malicious.packets == 0
    )

    pure_malicious_flows = sum(
        1 for f in flows.values()
        if f.benign.packets == 0 and f.malicious.packets > 0
    )

    print("\n=== PCAP SUMMARY ===")

    print(f"Packets read       : {total_packets:,}")
    print(f"Ignored packets    : {ignored_packets:,}")

    print()
    print(f"Total flows        : {total_flows:,}")
    print(f"Pure benign flows  : {pure_benign_flows:,}")
    print(f"Mixed flows        : {mixed_flows:,}")
    print(f"Pure malicious     : {pure_malicious_flows:,}")

    print("\n=== AVG INTRA-FLOW IAT ===")

    if avg_total is not None:
        print(
            f"Total     : {avg_total:.9f} s "
            f"({avg_total * 1e3:.6f} ms)"
        )

    if avg_benign is not None:
        print(
            f"Benign    : {avg_benign:.9f} s "
            f"({avg_benign * 1e3:.6f} ms)"
        )

    if avg_malicious is not None:
        print(
            f"Malicious : {avg_malicious:.9f} s "
            f"({avg_malicious * 1e3:.6f} ms)"
        )

    return


# Read the pcap and true label to populate the flow statistics and then print the summary of the attacks
def time_intra(a):

    print(f"\n=== {a.upper()} ===")
    tl = pd.read_csv(str(Path(ATTACKS[a]["tl"]).expanduser()))["True Labels"].to_numpy()

    flows = {}

    total_packets = 0
    ignored_packets = 0

    with PcapReader(str(Path(ATTACKS[a]["pcap"]).expanduser())) as reader:

        for pkt_index, pkt in enumerate(reader):

            if pkt_index >= len(tl):
                raise RuntimeError(
                    "PCAP contains more packets than the "
                    "ground-truth file."
                )

            total_packets += 1

            flow_id = get_flow_id(pkt)

            if flow_id is None:
                ignored_packets += 1
                continue

            ts = float(pkt.time)
            label = tl[pkt_index]

            if flow_id not in flows:
                flows[flow_id] = FlowStats()

            flows[flow_id].update(ts, label)

            # To visualize the state of the analysis
            if total_packets % 100000 == 0:
                print(
                    f"\rPackets: {total_packets:,} | "
                    f"Flows: {len(flows):,}",
                    end="",
                    flush=True,
                )

    if total_packets != len(tl):
        print(
            f"Warning: PCAP contains {total_packets:,} packets "
            f"but labels contain {len(tl):,} entries."
        )

    print_summary(
        a,
        flows,
        total_packets,
        ignored_packets,
    )

    return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        analyze_dataset(args.attack)
        time_intra(args.attack)
    else:
        print("error...write the name of a valid attack: python3 analysis_kitsune.py -a <attack_name>")
    
    return

if __name__ == "__main__":
    main()