import argparse

from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ARP, ICMP
import pandas as pd
from pathlib import Path
import numpy as np
import ipaddress

'''
Compute the Hamming distance for each packet depending on the warm-up threshold and associate it to the per-packet GT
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

# how the threshold is computed is reported in these functions
# it's replica of what is done in AS3
# a more detailed explaination is reported in sampling_policies/sampling_all_policies.py
def is_valid_ipv4(ip_text):

    try:
        ipaddress.IPv4Address(ip_text)
        return True
    except Exception:
        return False


def looks_like_mac(text):

    text = str(text).strip().lower()
    parts = text.split(":")

    if len(parts) != 6:
        return False

    valid_hex = set("0123456789abcdef")

    for part in parts:
        if len(part) != 2:
            return False
        if any(ch not in valid_hex for ch in part):
            return False
        
    return True


def parse_side_general(side):

    side = str(side).strip()

    if not side:
        raise ValueError("Empty side")
    if "::" in side:
        raise ValueError("IPv6 row")
    if looks_like_mac(side):
        raise ValueError("MAC-only row")
    if is_valid_ipv4(side):
        return side, 0

    if ":" in side:
        ip_part, last_part = side.rsplit(":", 1)
        ip_part = ip_part.strip()
        last_part = last_part.strip().lower()

        if is_valid_ipv4(ip_part) and last_part == "":
            return ip_part, 0
        if is_valid_ipv4(ip_part) and last_part.isdigit():
            return ip_part, int(last_part)
        if is_valid_ipv4(ip_part) and last_part in {"icmp", "arp"}:
            return ip_part, 0

    raise ValueError(f"Unsupported side format: {side}")


def parse_flowid_general(flow_id):

    if flow_id is None or (isinstance(flow_id, float) and np.isnan(flow_id)):
        raise ValueError("NaN FlowID")

    flow_id = str(flow_id).strip()

    if not flow_id:
        raise ValueError("Empty FlowID")
    if "_" not in flow_id:
        raise ValueError("Missing '_' separator")

    left, right = flow_id.split("_", 1)
    src_ip, src_port = parse_side_general(left)
    dst_ip, dst_port = parse_side_general(right)

    return src_ip, src_port, dst_ip, dst_port


def ip_to_uint32(ip_text):
    return int(ipaddress.IPv4Address(ip_text))


def build_packet_bits_from_flowids(flow_idss):

    flow_ids = np.asarray(flow_idss).copy()
    n_packets = len(flow_ids)

    packet_bytes = np.zeros((n_packets, 12), dtype=np.uint8)
    valid_mask = np.zeros(n_packets, dtype=bool)
    invalid_details = []

    for i, flow_id in enumerate(flow_ids):

        try:
            src_ip, src_port, dst_ip, dst_port = parse_flowid_general(flow_id)
            src_ip_bytes = np.array([ip_to_uint32(src_ip)], dtype=">u4").view(np.uint8)
            src_port_bytes = np.array([src_port], dtype=">u2").view(np.uint8)
            dst_ip_bytes = np.array([ip_to_uint32(dst_ip)], dtype=">u4").view(np.uint8)
            dst_port_bytes = np.array([dst_port], dtype=">u2").view(np.uint8)

            packet_bytes[i, 0:4] = src_ip_bytes
            packet_bytes[i, 4:6] = src_port_bytes
            packet_bytes[i, 6:10] = dst_ip_bytes
            packet_bytes[i, 10:12] = dst_port_bytes
            valid_mask[i] = True

        except Exception as exc:
            invalid_details.append((i, flow_id, str(exc)))

    packet_bits = np.unpackbits(packet_bytes, axis=1)
    
    return packet_bits, valid_mask, invalid_details


def create_flow_labels_hamming_distance(a):

    print(f"Reading the flow_labels.csv for attack {a}")
    flow_labels_path = str(Path(ATTACKS[a]["flow_labels_path"]).expanduser())
    flow_labels = pd.read_csv(flow_labels_path)

    flow_ids = flow_labels["flow_id"]
    labels = flow_labels["label"].to_numpy()

    # Build binary representations
    print("Building packets binary representations")
    packet_bits, valid_mask, invalid_details = build_packet_bits_from_flowids(flow_ids)

    n_packets = len(flow_ids)

    per_packet_distance = np.full(n_packets,np.nan,dtype=np.float64)

    training_end = 55000
    warmup_malicious_target = 100

    indices = np.arange(n_packets)

    print("Computing the malicious prototype")
    malicious_mask = ((indices >= training_end) & valid_mask & (labels == 1))
    malicious_indices = np.flatnonzero(malicious_mask)

    if len(malicious_indices) < warmup_malicious_target:
        raise ValueError(
            f"{a}: only {len(malicious_indices)} valid malicious samples found after index {training_end}; {warmup_malicious_target} required."
        )

    # First 100 malicious samples for the warm-up threshold
    warmup_indices = malicious_indices[:warmup_malicious_target]
    malicious_bit_counts = packet_bits[warmup_indices].sum(axis=0)

    # consensus between the warm-up malicious packets to reach the malicious prototype
    malicious_prototype = (malicious_bit_counts >= (warmup_malicious_target / 2)).astype(np.uint8)

    # Last packet involved in constructing the prototype
    last_warmup_idx = warmup_indices[-1]

    evaluation_mask = ((indices > last_warmup_idx) & valid_mask)

    # every operation is vectorized via numpy so the result is an array with the average hamming distance
    per_packet_distance[evaluation_mask] = np.mean(packet_bits[evaluation_mask] != malicious_prototype, axis=1)

    flow_labels["hamming_distance"] = per_packet_distance

    output_path = f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/{a}_flow_labels_hamming.csv"
    print(f"Writing flow labels with Hamming distance to {output_path}")
    flow_labels.to_csv(str(Path(output_path).expanduser()), index=False)

    
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        create_flow_labels_hamming_distance(args.attack)
    else:
        print("error...write the name of a valid attack: python3 computing_flow_label_threshold.py -a <attack_name>")

    return

if __name__ == "__main__":
    main()