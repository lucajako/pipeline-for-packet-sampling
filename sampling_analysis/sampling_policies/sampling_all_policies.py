import os
import csv
import json
import numpy as np
from pathlib import Path
import ipaddress

'''
Helper functions:
    *   probabilistic_sampling to compute the sampling mask for a given rate and number of packets
    *   adaptive_probability to compute the probability depending on the number of packet sampled for a specific flow
    *   set of functions + build_packet_bits_from_flowids to compute the IPv4 bit mask of all packets for hamming distance calculation
    *   compute metrics to compute per-packet and per-flow metrics (
            tp_pkt, tn_pkt, fp_pkt, fn_pkt, num_pkt_sampled,
            tp_flow, tn_flow, fp_flow, fn_flow, num_flow_sampled,
            list_pkts_to_inference: (index_of_pkt, flow_id, B/M)
            )
'''

def probabilistic_sampling(rate, n_packets):
    sampling_probabilities = np.random.uniform(0, 1, n_packets)
    return sampling_probabilities < rate

def adaptive_probability(prob, number_pkt_sampled):
    return prob / max(1, 2 ** number_pkt_sampled)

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

def compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow, as3_similarity_prob=None, uniform_prob=None):

    # per-packet metrics 
    tp_pkt = np.sum((pred == 1) & (tl_pkt == 1))
    fp_pkt = np.sum((pred == 1) & (tl_pkt == 0))
    fn_pkt = np.sum((pred == 0) & (tl_pkt == 1))
    tn_pkt = np.sum((pred == 0) & (tl_pkt == 0))

    sampled_pkt_count = int(np.count_nonzero(sampling_mask))

    #per-flow metrics
    list_of_pkts = []
    flow_sampled_memory = {} # flow id as key, flow_sampled_counter as data
    flow_memory = {} # 0 if benign, 1 malicious

    #as3_similarity_prob and uniform_prob are only used for as3 policy
    #to intercept how similarity drives the sampling probability for each packet.
    if as3_similarity_prob is not None:

        for i, (sampled, flow, prediction, sim_prob, unif_prob) in enumerate(
            zip(sampling_mask, flow_ids, pred, as3_similarity_prob, uniform_prob)
        ):

            if flow not in flow_memory:
                flow_memory[flow] = int(prediction)
            elif int(prediction) == 1:
                flow_memory[flow] = 1
            
            if sampled:
                flow_sampled_memory[flow] = (flow_sampled_memory.get(flow, 0) + 1)
                list_of_pkts.append([ int(i), float(sim_prob), float(unif_prob)])
    else:

        for i, (sampled, flow, prediction) in enumerate(   
                zip(sampling_mask, flow_ids, pred)
            ):
    
                if flow not in flow_memory:
                    flow_memory[flow] = int(prediction)
                elif int(prediction) == 1:
                    flow_memory[flow] = 1
                
                if sampled:
                    flow_sampled_memory[flow] = (flow_sampled_memory.get(flow, 0) + 1)

    dict_tl_flow = {
        fi: int(label) for fi, label in tl_flow
    }

    tp_flow = 0
    fp_flow = 0
    fn_flow = 0
    tn_flow = 0
    
    for f, be in flow_memory.items():

        tl = dict_tl_flow[f]

        if tl == 1:
            if be == 1:
                tp_flow += 1
            else:
                fn_flow += 1
        else:
            if be == 1:
                fp_flow += 1
            else:
                tn_flow += 1

    sampled_flow_count = len(flow_sampled_memory)

    return tp_pkt, fp_pkt, fn_pkt, tn_pkt, sampled_pkt_count, tp_flow, fp_flow, fn_flow, tn_flow, sampled_flow_count, list_of_pkts

'''
    Sampling policies:
    *   ns: sample packets randomly with a given rate
    *   fs: sample packets based on flow ids, ensuring that if a flow is detected as malicious, all its packets are labeled as malicious
    *   as3: fn plus a similarity mechanism for adjusting the probability to sample a flow
'''

def ns(pred, flow_ids, rate, tl_pkt, tl_flow):

    # naive sampling logic
    sampling_mask = probabilistic_sampling(rate, len(pred))
    pred[sampling_mask == False] = 0

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow)
    

def fs(pred, flow_ids, rate, tl_pkt, tl_flow):

    # firewall
    nest = set()
    sampling_mask = probabilistic_sampling(rate, len(pred))

    for i in range(len(pred)):

        flow = flow_ids[i]

        if flow in nest:
            # firewall in action
            pred[i] = 1
            sampling_mask[i] = 0
        else:
            if sampling_mask[i] and pred[i]:
                nest.add(flow)
            else:
                pred[i] = 0

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow)
    
'''
def as3(pred, flow_ids, rate, tl_pkt, tl_flow, packet_bits, valid_bit_mask, warmup_pkts, tau_H, benign_prob_div):

    n_packets = len(pred)
    p0 = float(rate)

    # firewall
    nest = set()
    sampling_mask = np.zeros(n_packets, dtype=np.int8)
    uniform_prob = np.zeros(n_packets, dtype=np.float32)
    as3_similarity_prob = np.zeros(n_packets, dtype=np.float32)
    flow_sample_counts = {} # needed to count packets sampled per flow

    # warmup variables
    malicious_bit_counts = np.zeros(packet_bits.shape[1], dtype=np.int64)
    malicious_valid_seen = 0

    for i in range(n_packets):

        flow = flow_ids[i]

        if flow in nest:
            # firewall in action
            pred[i] = 1
            sampling_mask[i] = 0
        else:
            if malicious_valid_seen < warmup_pkts:
                # WARM-UP PHASE:
                # collecting first malicious packets using adaptive sampling
                sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
            else:
                # SIMILARITY-based SELECTIVE PHASE:
                # flow match first, otherwise flow hamming distance drives sampling
                if flow_sample_counts.get(flow, 0) > 0:
                    sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
                else:
                    sample_probability = p0

                    if valid_bit_mask[i]:

                        malicious_prototype = (malicious_bit_counts >= (malicious_valid_seen / 2)).astype(np.uint8)
                        hamming_distance = np.mean(packet_bits[i] != malicious_prototype)

                        if hamming_distance > tau_H:
                            sample_probability = p0 / benign_prob_div                        

            uniform_prob[i] = np.random.rand()
            if uniform_prob[i] < sample_probability:
                as3_similarity_prob[i] = sample_probability
                flow_sample_counts[flow] = flow_sample_counts.get(flow, 0) + 1
                sampling_mask[i] = 1

                if pred[i] == 1:
                    nest.add(flow)

                    # only in WARMUP PHASE
                    if malicious_valid_seen < warmup_pkts and valid_bit_mask[i]:
                        malicious_bit_counts += packet_bits[i]
                        malicious_valid_seen += 1
            else:
                pred[i] = 0
                sampling_mask[i] = 0

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow, as3_similarity_prob=as3_similarity_prob, uniform_prob=uniform_prob)
'''

def as3_exp(pred, flow_ids, rate, tl_pkt, tl_flow, packet_bits, valid_bit_mask, warmup_pkts, tau_H, alpha):

    n_packets = len(pred)
    p0 = float(rate)

    # firewall
    nest = set()
    sampling_mask = np.zeros(n_packets, dtype=np.int8)
    uniform_prob = np.zeros(n_packets, dtype=np.float32)
    as3_similarity_prob = np.zeros(n_packets, dtype=np.float32)
    flow_sample_counts = {} # needed to count packets sampled per flow

    # warmup variables
    malicious_bit_counts = np.zeros(packet_bits.shape[1], dtype=np.int64)
    malicious_valid_seen = 0

    for i in range(n_packets):

        flow = flow_ids[i]

        if flow in nest:
            # firewall in action
            pred[i] = 1
            sampling_mask[i] = 0
        else:
            if malicious_valid_seen < warmup_pkts:
                # WARM-UP PHASE:
                # collecting first malicious packets using adaptive sampling
                sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
            else:
                # SIMILARITY-based SELECTIVE PHASE:
                # flow match first, otherwise flow hamming distance drives sampling
                if flow_sample_counts.get(flow, 0) > 0:
                    sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
                else:
                    sample_probability = p0

                    if valid_bit_mask[i]:

                        malicious_prototype = (malicious_bit_counts >= (malicious_valid_seen / 2)).astype(np.uint8)
                        hamming_distance = np.mean(packet_bits[i] != malicious_prototype)

                        exp = (tau_H - hamming_distance) / (1.0 - tau_H)

                        sample_probability = p0 * (alpha ** exp)
                        sample_probability = sample_probability if sample_probability < 1.0 else 1.0

            uniform_prob[i] = np.random.rand()
            as3_similarity_prob[i] = sample_probability

            if uniform_prob[i] < sample_probability:            
                flow_sample_counts[flow] = flow_sample_counts.get(flow, 0) + 1
                sampling_mask[i] = 1

                if pred[i] == 1:
                    nest.add(flow)

                    # only in WARMUP PHASE
                    if malicious_valid_seen < warmup_pkts and valid_bit_mask[i]:
                        malicious_bit_counts += packet_bits[i]
                        malicious_valid_seen += 1
            else:
                pred[i] = 0
                sampling_mask[i] = 0

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow, as3_similarity_prob=as3_similarity_prob, uniform_prob=uniform_prob)

def as3_amp_exp(pred, flow_ids, rate, tl_pkt, tl_flow, packet_bits, valid_bit_mask, warmup_pkts, tau_H, alpha):

    n_packets = len(pred)
    p0 = float(rate)

    # firewall
    nest = set()
    sampling_mask = np.zeros(n_packets, dtype=np.int8)
    uniform_prob = np.zeros(n_packets, dtype=np.float32)
    as3_similarity_prob = np.zeros(n_packets, dtype=np.float32)
    flow_sample_counts = {} # needed to count packets sampled per flow

    # warmup variables
    malicious_bit_counts = np.zeros(packet_bits.shape[1], dtype=np.int64)
    malicious_valid_seen = 0

    for i in range(n_packets):

        flow = flow_ids[i]

        if flow in nest:
            # firewall in action
            pred[i] = 1
            sampling_mask[i] = 0
        else:
            if malicious_valid_seen < warmup_pkts:
                # WARM-UP PHASE:
                # collecting first malicious packets using adaptive sampling
                sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
            else:
                # SIMILARITY-based SELECTIVE PHASE:
                # flow match first, otherwise flow hamming distance drives sampling
                if flow_sample_counts.get(flow, 0) > 0:
                    sample_probability = adaptive_probability(p0, flow_sample_counts.get(flow, 0))
                else:
                    sample_probability = p0

                    if valid_bit_mask[i]:

                        malicious_prototype = (malicious_bit_counts >= (malicious_valid_seen / 2)).astype(np.uint8)
                        hamming_distance = np.mean(packet_bits[i] != malicious_prototype)

                        exp = (tau_H - hamming_distance) / (tau_H + (1.0 - 2.0 * tau_H) * hamming_distance)

                        sample_probability = p0 * (alpha ** exp)
                        sample_probability = sample_probability if sample_probability < 1.0 else 1.0

            uniform_prob[i] = np.random.rand()
            as3_similarity_prob[i] = sample_probability

            if uniform_prob[i] < sample_probability:            
                flow_sample_counts[flow] = flow_sample_counts.get(flow, 0) + 1
                sampling_mask[i] = 1

                if pred[i] == 1:
                    nest.add(flow)

                    # only in WARMUP PHASE
                    if malicious_valid_seen < warmup_pkts and valid_bit_mask[i]:
                        malicious_bit_counts += packet_bits[i]
                        malicious_valid_seen += 1
            else:
                pred[i] = 0
                sampling_mask[i] = 0

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow, as3_similarity_prob=as3_similarity_prob, uniform_prob=uniform_prob)

# collecting for each policies, each iteration, each sampling probability
# list of packets sent to inference + per-pkt and per-flow FN, FP, TN, TP
# PAY ATTENTION: every input numpy array has to be copied by this function (a.k.a the caller) 
def benchmark(attack_name, predictions, flow_ids, tl_pkt, tl_flow, destination_folder, ebpf,
    iterations=10,
    warmup_pkts=100, tau_H=0.175, benign_prob_div=10.0
):
    
    rates = [0.0000025, 0.000005, 0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1]

    packet_bits, valid_bit_mask, invalid_flow_details = build_packet_bits_from_flowids(flow_ids.copy())
    print(f"Valid FlowIDs for Hamming: {int(valid_bit_mask.sum())} / {len(flow_ids)}")
    print(f"Invalid FlowIDs for Hamming: {len(invalid_flow_details)}")
    if invalid_flow_details:
        print("First 10 invalid FlowIDs:")
        for row_index, flow_id, reason in invalid_flow_details[:10]:
            print(f" idx={row_index} flowID={flow_id} reason={reason}")
    if ebpf:
        csv_metrics_path = destination_folder + f"/{attack_name}_metrics_it_{iterations}_ebpf.csv"
        csv_list_pkts_path = destination_folder + f"/{attack_name}_list_pkts_it_{iterations}_ebpf.csv"
    else:
        csv_metrics_path = destination_folder + f"/{attack_name}_metrics_it_{iterations}.csv"
        csv_list_pkts_path = destination_folder + f"/{attack_name}_list_pkts_it_{iterations}.csv"

    csv_metrics = []
    csv_list_pkts = []
    
    print("\n\033[1;97mArchitecture Benchmarks 🏛️\033[0m")
    print("\033[90mStarting the benchmarking procedure...\033[0m")

    for rate in rates:

        print(f"Sampling Rate: {rate}")

        for it in range(iterations):

            print(f"Iteration: {it}")

            ns_out = ns(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy())

            fs_out = fs(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy())

            as3_exp_1_out = as3_exp(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(), valid_bit_mask.copy(),
                warmup_pkts, tau_H, 1.0
                )

            as3_exp_5_out = as3_exp(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(), valid_bit_mask.copy(),
                warmup_pkts, tau_H, 5.0
                )

            as3_exp_10_out = as3_exp(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(), valid_bit_mask.copy(),
                warmup_pkts, tau_H, benign_prob_div
                )

            as3_amp_exp_5_out = as3_amp_exp(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(), valid_bit_mask.copy(),
                warmup_pkts, tau_H, 5.0
                )

            as3_amp_exp_10_out = as3_amp_exp(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(), valid_bit_mask.copy(),
                warmup_pkts, tau_H, benign_prob_div
                )

            csv_metrics.append({
                "rate": rate,
                "iteration": it,

                "ns_tp_pkt": ns_out[0],
                "ns_fp_pkt": ns_out[1],
                "ns_fn_pkt": ns_out[2],
                "ns_tn_pkt": ns_out[3],
                "ns_sampled_pkt_count": ns_out[4],
                "ns_tp_flow": ns_out[5],
                "ns_fp_flow": ns_out[6],
                "ns_fn_flow": ns_out[7],
                "ns_tn_flow": ns_out[8],
                "ns_sampled_flow_count": ns_out[9],

                "fs_tp_pkt": fs_out[0],
                "fs_fp_pkt": fs_out[1],
                "fs_fn_pkt": fs_out[2],
                "fs_tn_pkt": fs_out[3],
                "fs_sampled_pkt_count": fs_out[4],
                "fs_tp_flow": fs_out[5],
                "fs_fp_flow": fs_out[6],
                "fs_fn_flow": fs_out[7],
                "fs_tn_flow": fs_out[8],
                "fs_sampled_flow_count": fs_out[9],

                "as3_exp_1_tp_pkt": as3_exp_1_out[0],
                "as3_exp_1_fp_pkt": as3_exp_1_out[1],
                "as3_exp_1_fn_pkt": as3_exp_1_out[2],
                "as3_exp_1_tn_pkt": as3_exp_1_out[3],
                "as3_exp_1_sampled_pkt_count": as3_exp_1_out[4],
                "as3_exp_1_tp_flow": as3_exp_1_out[5],
                "as3_exp_1_fp_flow": as3_exp_1_out[6],
                "as3_exp_1_fn_flow": as3_exp_1_out[7],
                "as3_exp_1_tn_flow": as3_exp_1_out[8],
                "as3_exp_1_sampled_flow_count": as3_exp_1_out[9],

                "as3_exp_5_tp_pkt": as3_exp_5_out[0],
                "as3_exp_5_fp_pkt": as3_exp_5_out[1],
                "as3_exp_5_fn_pkt": as3_exp_5_out[2],
                "as3_exp_5_tn_pkt": as3_exp_5_out[3],
                "as3_exp_5_sampled_pkt_count": as3_exp_5_out[4],
                "as3_exp_5_tp_flow": as3_exp_5_out[5],
                "as3_exp_5_fp_flow": as3_exp_5_out[6],
                "as3_exp_5_fn_flow": as3_exp_5_out[7],
                "as3_exp_5_tn_flow": as3_exp_5_out[8],
                "as3_exp_5_sampled_flow_count": as3_exp_5_out[9],

                "as3_exp_10_tp_pkt": as3_exp_10_out[0],
                "as3_exp_10_fp_pkt": as3_exp_10_out[1],
                "as3_exp_10_fn_pkt": as3_exp_10_out[2],
                "as3_exp_10_tn_pkt": as3_exp_10_out[3],
                "as3_exp_10_sampled_pkt_count": as3_exp_10_out[4],
                "as3_exp_10_tp_flow": as3_exp_10_out[5],
                "as3_exp_10_fp_flow": as3_exp_10_out[6],
                "as3_exp_10_fn_flow": as3_exp_10_out[7],
                "as3_exp_10_tn_flow": as3_exp_10_out[8],
                "as3_exp_10_sampled_flow_count": as3_exp_10_out[9],

                "as3_amp_exp_5_tp_pkt": as3_amp_exp_5_out[0],
                "as3_amp_exp_5_fp_pkt": as3_amp_exp_5_out[1],
                "as3_amp_exp_5_fn_pkt": as3_amp_exp_5_out[2],
                "as3_amp_exp_5_tn_pkt": as3_amp_exp_5_out[3],
                "as3_amp_exp_5_sampled_pkt_count": as3_amp_exp_5_out[4],
                "as3_amp_exp_5_tp_flow": as3_amp_exp_5_out[5],
                "as3_amp_exp_5_fp_flow": as3_amp_exp_5_out[6],
                "as3_amp_exp_5_fn_flow": as3_amp_exp_5_out[7],
                "as3_amp_exp_5_tn_flow": as3_amp_exp_5_out[8],
                "as3_amp_exp_5_sampled_flow_count": as3_amp_exp_5_out[9],

                "as3_amp_exp_10_tp_pkt": as3_amp_exp_10_out[0],
                "as3_amp_exp_10_fp_pkt": as3_amp_exp_10_out[1],
                "as3_amp_exp_10_fn_pkt": as3_amp_exp_10_out[2],
                "as3_amp_exp_10_tn_pkt": as3_amp_exp_10_out[3],
                "as3_amp_exp_10_sampled_pkt_count": as3_amp_exp_10_out[4],
                "as3_amp_exp_10_tp_flow": as3_amp_exp_10_out[5],
                "as3_amp_exp_10_fp_flow": as3_amp_exp_10_out[6],
                "as3_amp_exp_10_fn_flow": as3_amp_exp_10_out[7],
                "as3_amp_exp_10_tn_flow": as3_amp_exp_10_out[8],
                "as3_amp_exp_10_sampled_flow_count": as3_amp_exp_10_out[9],

            })

            csv_list_pkts.append({
                "rate": rate,
                "iteration": it,
                "ns_list_of_pkts": json.dumps(ns_out[10]),
                "fs_list_of_pkts": json.dumps(fs_out[10]),
                "as3_exp_1_list_of_pkts": json.dumps(as3_exp_1_out[10]),
                "as3_exp_5_list_of_pkts": json.dumps(as3_exp_5_out[10]),
                "as3_exp_10_list_of_pkts": json.dumps(as3_exp_10_out[10]),
                "as3_amp_exp_5_list_of_pkts": json.dumps(as3_amp_exp_5_out[10]),
                "as3_amp_exp_10_list_of_pkts": json.dumps(as3_amp_exp_10_out[10]),
            })

            # to retrieve the lists
            # sampled_packets = json.loads(row["ns_list_of_pkt_sampled"])

    print("Writing the metrics...")
    with open(csv_metrics_path, "w", newline="") as csvfile:

        fieldnames = list(csv_metrics[0].keys())
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_metrics)

    # Sampled-packet CSV
    with open(csv_list_pkts_path, "w", newline="") as csvfile:

        fieldnames = list(csv_list_pkts[0].keys())

        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_list_pkts)

    return
