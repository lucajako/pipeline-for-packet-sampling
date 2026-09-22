#!/usr/bin/env python3

import argparse
import csv
import pandas as pd
from pathlib import Path
from collections import defaultdict

import numpy as np
from scapy.all import PcapReader, Ether, IP, IPv6, TCP, UDP, ICMP, ARP

DATASET = {
    "active_wiretap": {
        "pcap": "active_wiretap.pcapng",
        "tl": "active_wiretap_TL.csv",
    },
    "arp_mitm": {
        "pcap": "arp_mitm.pcapng",
        "tl": "arp_mitm_TL.csv",
    },
    "mirai_botnet": {
        "pcap": "mirai_botnet_no_cdp.pcap",
        "tl": "mirai_botnet_no_cdp_TL.csv",
    },
    "ssdp_flood": {
        "pcap": "ssdp_flood.pcap",
        "tl": "ssdp_flood_TL.csv",
    }
}

ATTACKS = {}

ATTACKS["active_wiretap"] = {}
ATTACKS["arp_mitm"] = {}
ATTACKS["mirai_botnet"] = {}
ATTACKS["ssdp_flood"] = {}

for attack in ATTACKS:
    ATTACKS[attack]["packets"] = {}
    ATTACKS[attack]["packets"]["benign"] = 0
    ATTACKS[attack]["packets"]["malicious"] = 0
    ATTACKS[attack]["packets"]["ignored"] = 0
    ATTACKS[attack]["flow"] = {}
    ATTACKS[attack]["flow"]["benign"] = 0
    ATTACKS[attack]["flow"]["malicious"] = 0

def packet_to_4tuple(pkt):

    src_ip = None
    dst_ip = None
    src_port = 0
    dst_port = 0

    # IPv4

    if IP in pkt:

        ip = pkt[IP]

        src_ip = ip.src
        dst_ip = ip.dst

        if TCP in pkt:
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)

        elif UDP in pkt:
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

        else:
            # ICMP or any other L4 protocol without TCP/UDP ports.
            src_port = 0
            dst_port = 0

    # IPv6

    elif IPv6 in pkt:

        ip = pkt[IPv6]

        src_ip = ip.src
        dst_ip = ip.dst

        if TCP in pkt:
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)

        elif UDP in pkt:
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

        else:
            # ICMPv6 or other protocol without ports.
            src_port = 0
            dst_port = 0

    # ARP

    elif ARP in pkt:

        arp = pkt[ARP]

        # Protocol addresses rather than MAC addresses.
        src_ip = arp.psrc
        dst_ip = arp.pdst

        src_port = 0
        dst_port = 0

    else:
        src_mac = pkt.src
        dst_mac = pkt.dst

        return str(src_mac) + "_" + str(dst_mac)

    return str(src_ip) + ":" + str(src_port) + "_" + str(dst_ip) + ":" + str(dst_port)

def analyze_dataset(attack):

    benign_packets = 0
    malicious_packets = 0
    benign_flows = 0
    malicious_flows = 0
    ignored_packets = 0
    flow_memory = {} # flow_id as key, label as value

    tl = pd.read_csv(DATASET[attack]["tl"])

    with PcapReader(str(DATASET[attack]["pcap"])) as pcap:

        for packet_index, pkt in enumerate(pcap):

            status = bool(tl.iloc[packet_index]["True Labels"])

            if status:
                malicious_packets += 1
            else:
                benign_packets += 1

            flow = packet_to_4tuple(pkt)

            if flow is None:
                ignored_packets += 1
                print(f"Packet {packet_index} ignored")
                continue

            flow_memory[flow] = status

            if packet_index % 100000 == 0:
                print(f"Packet {packet_index}")

    for f in flow_memory:

        if flow_memory[f] == 0:
            benign_flows += 1
        elif flow_memory[f] == 1:
            malicious_flows += 1

    return benign_packets, malicious_packets, benign_flows, malicious_flows, ignored_packets


def print_results(attack):

    print(f"Attack: {attack}")
    print(f"Benign packets: {ATTACKS[attack]['packets']['benign']}")
    print(f"Malicious packets: {ATTACKS[attack]['packets']['malicious']}")
    print(f"Total packets: {ATTACKS[attack]['packets']['benign'] + ATTACKS[attack]['packets']['malicious']}")
    print(f"Benign flows: {ATTACKS[attack]['flow']['benign']}")
    print(f"Malicious flows: {ATTACKS[attack]['flow']['malicious']}")
    print(f"Total flows: {ATTACKS[attack]['flow']['benign'] + ATTACKS[attack]['flow']['malicious']}")
    print(f"Total packets ignored: {ATTACKS[attack]['packets']['ignored']}")

    return


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a",type=str, default=None)

    args = parser.parse_args()

    if args.attack:

        print(f"Analyzing dataset: {args.attack}\n")
        ATTACKS[args.attack]["packets"]["benign"], ATTACKS[args.attack]["packets"]["malicious"], ATTACKS[args.attack]["flow"]["benign"], ATTACKS[args.attack]["flow"]["malicious"], ATTACKS[args.attack]["packets"]["ignored"] = analyze_dataset(args.attack)
        
        print_results(args.attack)
        
    else:
        print("error...")

    return

if __name__ == "__main__":
    main()