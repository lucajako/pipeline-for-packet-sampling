import os
import csv
import math
import numpy as np
import matplotlib.pyplot as plot
from pathlib import Path
import ipaddress

'''
Helper functions:
    *   probabilistic_sampling to compute the sampling mask for a given rate and number of packets
    *   compute_metrics to compute per-packet and per-flow metrics (tp, tn, fp, fn)
'''

def probabilistic_sampling(rate, n_packets):
    
    sampling_probabilities = np.random.uniform(0, 1, n_packets)
    return sampling_probabilities < rate


def compute_metrics(predicted_labels, true_labels):
    
    predicted_labels = np.asarray(predicted_labels)
    true_labels = np.asarray(true_labels)

    tp = np.sum((predicted_labels == 1) & (true_labels == 1))
    fp = np.sum((predicted_labels == 1) & (true_labels == 0))
    fn = np.sum((predicted_labels == 0) & (true_labels == 1))
    tn = np.sum((predicted_labels == 0) & (true_labels == 0))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if len(true_labels) > 0 else 0.0

    return accuracy, precision, recall, f1, tp, fp, fn, tn

def compute_metrics_per_packet_and_per_flow(predicted_labels, true_labels, flow_ids):

    predicted_labels = np.asarray(predicted_labels)
    true_labels = np.asarray(true_labels)

    tp_per_packet = np.sum((predicted_labels == 1) & (true_labels == 1))
    fp_per_packet = np.sum((predicted_labels == 1) & (true_labels == 0))
    fn_per_packet = np.sum((predicted_labels == 0) & (true_labels == 1))
    tn_per_packet = np.sum((predicted_labels == 0) & (true_labels == 0))

    tp_per_flow = 0
    fp_per_flow = 0
    fn_per_flow = 0
    tn_per_flow = 0

    unique_flows = np.unique(flow_ids)

    for flow in unique_flows:

        flow_mask = (flow_ids == flow)
        flow_predicted = predicted_labels[flow_mask]
        flow_true = true_labels[flow_mask]

        flow_tp = np.sum((flow_predicted == 1) & (flow_true == 1))
        flow_fp = np.sum((flow_predicted == 1) & (flow_true == 0))
        flow_fn = np.sum((flow_predicted == 0) & (flow_true == 1))
        flow_tn = np.sum((flow_predicted == 0) & (flow_true == 0))

        if flow_tp > 0:
            tp_per_flow += 1
        elif flow_fp > 0:
            fp_per_flow += 1
        elif flow_fn > 0:
            fn_per_flow += 1
        else:
            tn_per_flow += 1

    return tp_per_packet, fp_per_packet, fn_per_packet, tn_per_packet, tp_per_flow, fp_per_flow, fn_per_flow, tn_per_flow

'''
    Our baseline sampling policies:
    *   naive_sampling: sample packets randomly with a given rate
    *   flow_aware_sampling: sample packets based on flow IDs, ensuring that if a flow is detected as malicious, all its packets are labeled as malicious
'''

def naive_sampling(predictions, rate, true_labels):
    
    sampled_predictions = np.asarray(predictions.copy())
    sampling_mask = probabilistic_sampling(rate, len(sampled_predictions))
    
    sampled_predictions[sampling_mask == False] = 0

    sampled_packet_count = int(np.count_nonzero(sampling_mask))

    # logic for per-flow metrics

    accuracy, precision, recall, f1, tp, fp, fn, tn = compute_metrics(sampled_predictions, true_labels)
    return accuracy, precision, recall, f1, tp, fp, fn, tn, sampled_packet_count


def flow_aware_sampling(predictions, flow_ids, rate, true_labels):

    nest = set()
    fs_predictions = np.asarray(predictions.copy())
    
    sampling_mask = probabilistic_sampling(rate, len(fs_predictions))
    sampled_wasps = 0
    flow_sample_counts = {}

    for i in range(len(fs_predictions)):
        flow = flow_ids[i]
        num_sampled = flow_sample_counts.get(flow, 0)

        if flow in nest:
            fs_predictions[i] = 1
        else:
            if sampling_mask[i]:

                sampled_wasps += 1
                flow_sample_counts[flow] = num_sampled + 1
                fs_predictions[i] = predictions[i]
                
                if predictions[i] == 1:
                    nest.add(flow)
            else:
                fs_predictions[i] = 0

    accuracy, precision, recall, f1, tp, fp, fn, tn = compute_metrics(fs_predictions, true_labels, nest)
    return accuracy, precision, recall, f1, sampled_wasps, tp, fp, fn, tn, flow_sample_counts

'''
    Functions for identifying the flowID format and converting it to a bit representation for Hamming distance calculations
'''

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


# =========================================================
# 4. ADAPTIVE + HAMMING HYBRID SAMPLING
# =========================================================

def adaptive_probability(prob, number_pkt_sampled):
    return prob / max(1, 2 ** number_pkt_sampled)

# AS3 sampling strategy with Hamming distance guidance for likely benign packets
def hybrid_adaptive_hamming_sampling(
    real_predictions,
    real_flow_ids,
    rate,
    real_true_labels,
    real_packet_bits,
    real_valid_bit_mask,
    warmup_malicious_target=100,
    hamming_threshold=0.2,
    benign_probability_divisor=10.0,
):
    """
    After warm-up:
       - If flowID is already known malicious -> label directly as 1.
       - Otherwise compute Hamming distance to malicious average.
       - If distance > threshold -> likely benign -> sample with p0 / 10.
       - If distance <= threshold -> likely malicious -> sample with p0.
       - If a sampled packet is malicious -> update prototype and malicious flow set.
       - Non-sampled packets are labeled with adaptive logic:
         known malicious flow => 1, otherwise 0.
    """
    predictions = np.asarray(real_predictions, dtype=np.uint8).copy()
    flow_ids = np.asarray(real_flow_ids).copy()
    true_labels = np.asarray(real_true_labels, dtype=np.uint8)
    packet_bits = np.asarray(real_packet_bits, dtype=np.uint8)
    valid_bit_mask = np.asarray(real_valid_bit_mask, dtype=bool)

    n_packets = len(predictions)
    p0 = float(rate)

    hybrid_predictions = np.zeros_like(predictions)
    malicious_flows = set()
    flow_sample_counts = {}

    malicious_bit_counts = np.zeros(packet_bits.shape[1], dtype=np.int64)
    malicious_seen = 0
    malicious_valid_seen = 0
    detected_hybrid = 0
    per_packet_distance = np.full(n_packets, np.nan, dtype=np.float64)
    per_packet_sampling_probability = np.zeros(n_packets, dtype=np.float64)

    for i in range(n_packets):

        flow = flow_ids[i]

        if flow in malicious_flows:

            hybrid_predictions[i] = 1
            detected_hybrid += 1
            continue

        num_sampled_for_flow = flow_sample_counts.get(flow, 0)

        # -------------------------------------------------
        # WARM-UP: collect the first malicious packets using adaptive sampling
        # -------------------------------------------------

        if malicious_seen < warmup_malicious_target:

            sample_probability = adaptive_probability(p0, num_sampled_for_flow)
            per_packet_sampling_probability[i] = sample_probability

            if np.random.rand() < sample_probability:

                flow_sample_counts[flow] = num_sampled_for_flow + 1
                hybrid_predictions[i] = predictions[i]

                if predictions[i] == 1:

                    malicious_flows.add(flow)

                    if valid_bit_mask[i]:
                        malicious_bit_counts += packet_bits[i]
                        malicious_valid_seen += 1

                    malicious_seen += 1
                    detected_hybrid += 1
            else:

                hybrid_predictions[i] = 1 if flow in malicious_flows else 0

            continue

        # -------------------------------------------------
        # POST-WARM-UP: flow match first, otherwise Hamming-guided sampling
        # -------------------------------------------------

        if malicious_seen > 0 and valid_bit_mask[i]:

            malicious_prototype = (malicious_bit_counts >= (malicious_valid_seen / 2.0)).astype(np.uint8)
            hamming_distance = np.mean(packet_bits[i] != malicious_prototype)
            per_packet_distance[i] = hamming_distance

            if hamming_distance > hamming_threshold:
                sample_probability = p0 / benign_probability_divisor
            else:
                sample_probability = p0
        else:
            sample_probability = p0

        per_packet_sampling_probability[i] = sample_probability

        if np.random.rand() < sample_probability:

            flow_sample_counts[flow] = num_sampled_for_flow + 1
            hybrid_predictions[i] = predictions[i]

            if predictions[i] == 1:

                malicious_flows.add(flow)

                if valid_bit_mask[i]:
                    malicious_bit_counts += packet_bits[i]
                    malicious_valid_seen += 1

                malicious_seen += 1
                detected_hybrid += 1
        else:
            hybrid_predictions[i] = 1 if flow in malicious_flows else 0

    accuracy, precision, recall, f1, tp, fp, fn, tn = compute_metrics(hybrid_predictions, true_labels)
    debug_info = {
        "per_packet_distance": per_packet_distance,
        "per_packet_sampling_probability": per_packet_sampling_probability,
        "malicious_warmup_count": malicious_seen,
        "malicious_valid_seen": malicious_valid_seen,
        "known_malicious_flow_count": len(malicious_flows),
    }

    return (
        accuracy,
        precision,
        recall,
        f1,
        detected_hybrid,
        tp,
        fp,
        fn,
        tn,
        flow_sample_counts,
        debug_info,
    )


# =========================================================
# 5. BENCHMARK
# =========================================================

def benchmark(
    real_predictions,
    real_flow_ids,
    real_true_labels,
    rates=None,
    iterations=100,
    destination_folder=None,
    training_packets=55000,
    tl_path=None,
    warmup_malicious_target=100,
    hamming_threshold=0.2,
    benign_probability_divisor=10.0,
):

    predictions = np.asarray(real_predictions, dtype=np.uint8).copy()
    flow_ids = np.asarray(real_flow_ids).copy()
    true_labels = np.asarray(real_true_labels, dtype=np.uint8).copy()

    if rates is None:
        rates = [0.0000025, 0.000005, 0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1]

    packet_bits, valid_bit_mask, invalid_flow_details = build_packet_bits_from_flowids(flow_ids)
    print(f"Valid FlowIDs for Hamming: {int(valid_bit_mask.sum())} / {len(flow_ids)}")
    print(f"Invalid FlowIDs for Hamming: {len(invalid_flow_details)}")
    if invalid_flow_details:
        print("First 10 invalid FlowIDs:")
        for row_index, flow_id, reason in invalid_flow_details[:10]:
            print(f"  idx={row_index} flowID={flow_id} reason={reason}")

    if destination_folder is None:
        destination_folder = str(Path.home() / "Desktop")
    os.makedirs(destination_folder, exist_ok=True)

    plots_folder = os.path.join(destination_folder, "plots")
    metrics_folder = os.path.join(destination_folder, "metrics")
    os.makedirs(plots_folder, exist_ok=True)
    os.makedirs(metrics_folder, exist_ok=True)

    attack = input("\033[97mAttack : \033[0m").lower()
    csv_path = os.path.join(metrics_folder, f"{attack}_AS3_metrics.csv")

    naive_recall_results, naive_precision_results, naive_f1_results, naive_accuracy_results = [], [], [], []
    naive_tp_results, naive_fp_results, naive_fn_results, naive_tn_results = [], [], [], []

    wasp_recall_results, wasp_precision_results, wasp_f1_results, wasp_accuracy_results = [], [], [], []
    wasp_tp_results, wasp_fp_results, wasp_fn_results, wasp_tn_results = [], [], [], []

    hybrid_recall_results, hybrid_precision_results, hybrid_f1_results, hybrid_accuracy_results = [], [], [], []
    hybrid_tp_results, hybrid_fp_results, hybrid_fn_results, hybrid_tn_results = [], [], [], []
    hybrid_detected_results = []
    hybrid_malicious_warmup_count_results = 0
    hybrid_malicious_valid_seen_results = 0
    hybrid_malicious_flow_count_results = 0

    naive_avg_num_packet_rate = [0.0] * len(rates)
    wasp_flow_avg_num_packet_rate = {}
    wasp_tot_num_sampled_pkg = [0.0] * len(rates)
    hybrid_flow_avg_num_packet_rate = {}
    hybrid_tot_num_sampled_pkg = [0.0] * len(rates)

    csv_data = []

    print("\n\033[1;97mArchitecture Benchmarks 🏛️\033[0m")
    print("\033[90mStarting the benchmarking procedure...\033[0m")

    for rate_idx, rate in enumerate(rates):
        n_packets = len(predictions)
        sampled_with_kitnet = math.floor(n_packets * rate)

        print(f"\033[97m\nSampling Rate [\033[90m R \033[37m] is \033[1m{rate / (10 ** int(math.log10(rate))):.2f} × 10^{int(math.log10(rate))}\033[0m\033[90m or {rate:.8f}\033[0m")
        print(f"\033[97mSampling Period [\033[90m 1/R \033[37m] is \033[1m{(1/rate) / (10 ** int(math.log10(1/rate))):.2f} × 10^{int(math.log10(1/rate))}\033[0m\033[90m or {1/rate:.8f}\033[0m")
        print("\033[90m" + "─" * 57 + "\033[0m")
        print(f"\033[97mKitNET [\033[90m P \033[37m] is processing \033[1m{sampled_with_kitnet}\033[0m\033[90m packets\033[0m")
        print(f"\033[97mHeuristic labeling [\033[90m 1-P \033[37m] is predicting \033[1m{n_packets - sampled_with_kitnet}\033[0m\033[90m packets\033[0m")

        total_naive_recall = total_naive_precision = total_naive_f1 = total_naive_accuracy = 0.0
        total_naive_tp = total_naive_fp = total_naive_fn = total_naive_tn = 0.0
        total_naive_packet = 0.0

        total_wasp_recall = total_wasp_precision = total_wasp_f1 = total_wasp_accuracy = 0.0
        total_wasp_tp = total_wasp_fp = total_wasp_fn = total_wasp_tn = 0.0
        total_wasp_detected = 0.0

        total_hybrid_recall = total_hybrid_precision = total_hybrid_f1 = total_hybrid_accuracy = 0.0
        total_hybrid_tp = total_hybrid_fp = total_hybrid_fn = total_hybrid_tn = 0.0
        total_hybrid_detected = 0.0

        for _ in range(iterations):
            naive_out = naive_sampling(predictions, rate, true_labels)
            (
                naive_accuracy,
                naive_precision,
                naive_recall,
                naive_f1,
                naive_tp,
                naive_fp,
                naive_fn,
                naive_tn,
                naive_packet_num,
            ) = naive_out

            wasp_out = wasp_detection(predictions, flow_ids, rate, true_labels)
            (
                wasp_accuracy,
                wasp_precision,
                wasp_recall,
                wasp_f1,
                wasp_detected,
                wasp_tp,
                wasp_fp,
                wasp_fn,
                wasp_tn,
                wasp_packet_num,
            ) = wasp_out

            hybrid_out = hybrid_adaptive_hamming_sampling(
                predictions,
                flow_ids,
                rate,
                true_labels,
                packet_bits,
                valid_bit_mask,
                warmup_malicious_target=warmup_malicious_target,
                hamming_threshold=hamming_threshold,
                benign_probability_divisor=benign_probability_divisor,
            )
            (
                hybrid_accuracy,
                hybrid_precision,
                hybrid_recall,
                hybrid_f1,
                hybrid_detected,
                hybrid_tp,
                hybrid_fp,
                hybrid_fn,
                hybrid_tn,
                hybrid_packet_num,
                debug_info,
            ) = hybrid_out

            for flow, sampled_count in wasp_packet_num.items():
                if flow not in wasp_flow_avg_num_packet_rate:
                    wasp_flow_avg_num_packet_rate[flow] = [0.0] * len(rates)
                wasp_flow_avg_num_packet_rate[flow][rate_idx] += sampled_count

            for flow, sampled_count in hybrid_packet_num.items():
                if flow not in hybrid_flow_avg_num_packet_rate:
                    hybrid_flow_avg_num_packet_rate[flow] = [0.0] * len(rates)
                hybrid_flow_avg_num_packet_rate[flow][rate_idx] += sampled_count

            total_naive_packet += naive_packet_num

            total_naive_recall += naive_recall
            total_naive_precision += naive_precision
            total_naive_f1 += naive_f1
            total_naive_accuracy += naive_accuracy
            total_naive_tp += naive_tp
            total_naive_fp += naive_fp
            total_naive_fn += naive_fn
            total_naive_tn += naive_tn

            total_wasp_recall += wasp_recall
            total_wasp_precision += wasp_precision
            total_wasp_f1 += wasp_f1
            total_wasp_accuracy += wasp_accuracy
            total_wasp_tp += wasp_tp
            total_wasp_fp += wasp_fp
            total_wasp_fn += wasp_fn
            total_wasp_tn += wasp_tn
            total_wasp_detected += wasp_detected

            total_hybrid_recall += hybrid_recall
            total_hybrid_precision += hybrid_precision
            total_hybrid_f1 += hybrid_f1
            total_hybrid_accuracy += hybrid_accuracy
            total_hybrid_tp += hybrid_tp
            total_hybrid_fp += hybrid_fp
            total_hybrid_fn += hybrid_fn
            total_hybrid_tn += hybrid_tn
            total_hybrid_detected += hybrid_detected

            #hybrid_malicious_warmup_count_results += debug_info["malicious_warmup_count"]
            #hybrid_malicious_valid_seen_results += debug_info["malicious_valid_seen"]
            #hybrid_malicious_flow_count_results += debug_info["known_malicious_flow_count"]

        avg_naive_recall = total_naive_recall / iterations
        avg_naive_precision = total_naive_precision / iterations
        avg_naive_f1 = total_naive_f1 / iterations
        avg_naive_accuracy = total_naive_accuracy / iterations
        avg_naive_tp = total_naive_tp / iterations
        avg_naive_fp = total_naive_fp / iterations
        avg_naive_fn = total_naive_fn / iterations
        avg_naive_tn = total_naive_tn / iterations

        avg_wasp_recall = total_wasp_recall / iterations
        avg_wasp_precision = total_wasp_precision / iterations
        avg_wasp_f1 = total_wasp_f1 / iterations
        avg_wasp_accuracy = total_wasp_accuracy / iterations
        avg_wasp_tp = total_wasp_tp / iterations
        avg_wasp_fp = total_wasp_fp / iterations
        avg_wasp_fn = total_wasp_fn / iterations
        avg_wasp_tn = total_wasp_tn / iterations
        avg_wasp_detected = total_wasp_detected / iterations

        avg_hybrid_recall = total_hybrid_recall / iterations
        avg_hybrid_precision = total_hybrid_precision / iterations
        avg_hybrid_f1 = total_hybrid_f1 / iterations
        avg_hybrid_accuracy = total_hybrid_accuracy / iterations
        avg_hybrid_tp = total_hybrid_tp / iterations
        avg_hybrid_fp = total_hybrid_fp / iterations
        avg_hybrid_fn = total_hybrid_fn / iterations
        avg_hybrid_tn = total_hybrid_tn / iterations
        avg_hybrid_detected = total_hybrid_detected / iterations

        naive_avg_num_packet_rate[rate_idx] = total_naive_packet / iterations

        for flow in wasp_flow_avg_num_packet_rate:
            wasp_flow_avg_num_packet_rate[flow][rate_idx] /= iterations
            wasp_tot_num_sampled_pkg[rate_idx] += wasp_flow_avg_num_packet_rate[flow][rate_idx]

        for flow in hybrid_flow_avg_num_packet_rate:
            hybrid_flow_avg_num_packet_rate[flow][rate_idx] /= iterations
            hybrid_tot_num_sampled_pkg[rate_idx] += hybrid_flow_avg_num_packet_rate[flow][rate_idx]

        naive_recall_results.append(avg_naive_recall)
        naive_precision_results.append(avg_naive_precision)
        naive_f1_results.append(avg_naive_f1)
        naive_accuracy_results.append(avg_naive_accuracy)
        naive_tp_results.append(avg_naive_tp)
        naive_fp_results.append(avg_naive_fp)
        naive_fn_results.append(avg_naive_fn)
        naive_tn_results.append(avg_naive_tn)

        wasp_recall_results.append(avg_wasp_recall)
        wasp_precision_results.append(avg_wasp_precision)
        wasp_f1_results.append(avg_wasp_f1)
        wasp_accuracy_results.append(avg_wasp_accuracy)
        wasp_tp_results.append(avg_wasp_tp)
        wasp_fp_results.append(avg_wasp_fp)
        wasp_fn_results.append(avg_wasp_fn)
        wasp_tn_results.append(avg_wasp_tn)

        hybrid_recall_results.append(avg_hybrid_recall)
        hybrid_precision_results.append(avg_hybrid_precision)
        hybrid_f1_results.append(avg_hybrid_f1)
        hybrid_accuracy_results.append(avg_hybrid_accuracy)
        hybrid_tp_results.append(avg_hybrid_tp)
        hybrid_fp_results.append(avg_hybrid_fp)
        hybrid_fn_results.append(avg_hybrid_fn)
        hybrid_tn_results.append(avg_hybrid_tn)
        hybrid_detected_results.append(avg_hybrid_detected)

        csv_data.append({
            "rate": rate,

            # APS = Average Packets Sampled for this p0, averaged over iterations
            "naive_aps": naive_avg_num_packet_rate[rate_idx],
            "wasp_aps": wasp_tot_num_sampled_pkg[rate_idx],
            "hybrid_aps": hybrid_tot_num_sampled_pkg[rate_idx],

            "naive_recall": avg_naive_recall,
            "naive_precision": avg_naive_precision,
            "naive_f1": avg_naive_f1,
            "naive_accuracy": avg_naive_accuracy,
            "naive_tp": avg_naive_tp,
            "naive_fp": avg_naive_fp,
            "naive_fn": avg_naive_fn,
            "naive_tn": avg_naive_tn,
            "wasp_recall": avg_wasp_recall,
            "wasp_precision": avg_wasp_precision,
            "wasp_f1": avg_wasp_f1,
            "wasp_accuracy": avg_wasp_accuracy,
            "wasp_tp": avg_wasp_tp,
            "wasp_fp": avg_wasp_fp,
            "wasp_fn": avg_wasp_fn,
            "wasp_tn": avg_wasp_tn,
            "wasp_detected": avg_wasp_detected,
            "as3_recall": avg_hybrid_recall,
            "as3_precision": avg_hybrid_precision,
            "as3_f1": avg_hybrid_f1,
            "as3_accuracy": avg_hybrid_accuracy,
            "as3_tp": avg_hybrid_tp,
            "as3_fp": avg_hybrid_fp,
            "as3_fn": avg_hybrid_fn,
            "as3_tn": avg_hybrid_tn,
            "as3_detected": avg_hybrid_detected,
        })

        print("\033[90m" + "─" * 57 + "\033[0m")
        print("\033[1;96mMetrics\033[0m\n")
        print("\033[97mNaive Sampling\033[0m")
        print(f"\033[97mRecall is \033[1m{avg_naive_recall:.8f}\033[0m")
        print(f"\033[97mPrecision is \033[1m{avg_naive_precision:.8f}\033[0m")
        print(f"\033[97mF1 Score is \033[1m{avg_naive_f1:.8f}\033[0m")
        print(f"\033[97mAccuracy is \033[1m{avg_naive_accuracy:.8f}\033[0m")

        print("\n\033[97mWasp Detection\033[0m")
        print(f"\033[97mRecall is \033[1m{avg_wasp_recall:.8f}\033[0m")
        print(f"\033[97mPrecision is \033[1m{avg_wasp_precision:.8f}\033[0m")
        print(f"\033[97mF1 Score is \033[1m{avg_wasp_f1:.8f}\033[0m")
        print(f"\033[97mAccuracy is \033[1m{avg_wasp_accuracy:.8f}\033[0m")

        print("\n\033[97mAdaptive + Hamming\033[0m")
        print(f"\033[97mRecall is \033[1m{avg_hybrid_recall:.8f}\033[0m")
        print(f"\033[97mPrecision is \033[1m{avg_hybrid_precision:.8f}\033[0m")
        print(f"\033[97mF1 Score is \033[1m{avg_hybrid_f1:.8f}\033[0m")
        print(f"\033[97mAccuracy is \033[1m{avg_hybrid_accuracy:.8f}\033[0m")

    with open(csv_path, "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([f"{attack}", f"Training packets: {training_packets}", f"Packets processed: {len(predictions)}"])
        writer.writerow([])
        writer.writerow([
            "Sampling Rate",
            "NS_APS", "WD_APS", "AS_APS",
            "NS_Recall", "NS_Precision", "NS_F1", "NS_Accuracy",
            "NS_TP", "NS_FP", "NS_FN", "NS_TN",
            "WD_Recall", "WD_Precision", "WD_F1", "WD_Accuracy",
            "WD_TP", "WD_FP", "WD_FN", "WD_TN", "WD_Detected",
            "AS_Recall", "AS_Precision", "AS_F1", "AS_Accuracy",
            "AS_TP", "AS_FP", "AS_FN", "AS_TN", "AS_Detected",
        ])
        for data in csv_data:
            writer.writerow([
                data["rate"],
                f"{data['naive_aps']:.8f}", f"{data['wasp_aps']:.8f}", f"{data['hybrid_aps']:.8f}",
                f"{data['naive_recall']:.8f}", f"{data['naive_precision']:.8f}", f"{data['naive_f1']:.8f}", f"{data['naive_accuracy']:.8f}",
                f"{data['naive_tp']:.8f}", f"{data['naive_fp']:.8f}", f"{data['naive_fn']:.8f}", f"{data['naive_tn']:.8f}",
                f"{data['wasp_recall']:.8f}", f"{data['wasp_precision']:.8f}", f"{data['wasp_f1']:.8f}", f"{data['wasp_accuracy']:.8f}",
                f"{data['wasp_tp']:.8f}", f"{data['wasp_fp']:.8f}", f"{data['wasp_fn']:.8f}", f"{data['wasp_tn']:.8f}", f"{data['wasp_detected']:.8f}",
                f"{data['as3_recall']:.8f}", f"{data['as3_precision']:.8f}", f"{data['as3_f1']:.8f}", f"{data['as3_accuracy']:.8f}",
                f"{data['as3_tp']:.8f}", f"{data['as3_fp']:.8f}", f"{data['as3_fn']:.8f}", f"{data['as3_tn']:.8f}", f"{data['as3_detected']:.8f}",
            ])

    inverse_rates = [1 / rate for rate in rates]
    avg_sampled_pkt_hybrid = float(np.mean(hybrid_tot_num_sampled_pkg))
    avg_sampled_pkt_wasp = float(np.mean(wasp_tot_num_sampled_pkg))
    avg_sampled_pkt_naive = float(np.mean(naive_avg_num_packet_rate))

    attack_name = os.path.basename(os.path.dirname(tl_path)) if tl_path else attack
    sum_hybrid = list(map(sum, zip(*hybrid_flow_avg_num_packet_rate.values()))) if hybrid_flow_avg_num_packet_rate else [0.0] * len(rates)
    sum_wasp = list(map(sum, zip(*wasp_flow_avg_num_packet_rate.values()))) if wasp_flow_avg_num_packet_rate else [0.0] * len(rates)

    def plot_metric_pair(metric_name, naive_results, wasp_results, hybrid_results, ylim=(-0.05, 1.05), use_ylim=True):
        def style_common(ylabel):
            #plot.title(f"{attack_name}", fontsize=26)
            #plot.suptitle(
            #    f"Hybrid APS: {avg_sampled_pkt_hybrid:.2f} | Wasp APS: {avg_sampled_pkt_wasp:.2f} | Naive APS: {avg_sampled_pkt_naive:.2f}",
            #    fontsize=14,
            #)
            plot.ylabel(ylabel, fontweight="semibold", labelpad=10, fontsize=24)
            plot.grid(True, alpha=0.3, linestyle=":", color="gray")
            plot.legend(framealpha=1, facecolor="white", edgecolor="lightgray", fontsize=14)
            if use_ylim:
                plot.ylim(ylim[0], ylim[1])
            plot.tight_layout()

        plot.figure(figsize=(10, 6))
        plot.rcParams.update({"font.size": 22})
        plot.plot(inverse_rates, naive_results, marker="o", linestyle=":", linewidth=2, color="#0B84FF", label="Naive")
        plot.plot(inverse_rates, wasp_results, marker="s", linestyle="-", linewidth=2, color="#FF375F", label="WASP")
        plot.plot(inverse_rates, hybrid_results, marker="^", linestyle="-", linewidth=2, color="#34C759", label="AS3")
        plot.xlabel("1/R", fontweight="semibold", labelpad=10, fontsize=24)
        plot.xscale("log")
        style_common(metric_name)
        plot.savefig(os.path.join(plots_folder, f"{attack.lower()}_{metric_name.replace(' ', '').lower()}.pdf"))
        plot.close()

        plot.figure(figsize=(10, 6))
        plot.rcParams.update({"font.size": 22})
        plot.plot(naive_avg_num_packet_rate, naive_results, marker="o", linestyle="-", linewidth=2, color="#0B84FF", label="Naive")
        plot.plot(sum_wasp, wasp_results, marker="s", linestyle="-", linewidth=2, color="#FF375F", label="WASP")
        plot.plot(sum_hybrid, hybrid_results, marker="^", linestyle="-", linewidth=2, color="#34C759", label="AS3")
        plot.xlabel("Number of packets sampled", fontweight="semibold", labelpad=10, fontsize=24)
        plot.xscale("log")
        style_common(metric_name)
        plot.savefig(os.path.join(plots_folder, f"{attack.lower()}_{metric_name.replace(' ', '').lower()}_pktnumber.pdf"))
        plot.close()

    #plot_metric_pair("Recall", naive_recall_results, wasp_recall_results, hybrid_recall_results)
    #plot_metric_pair("Precision", naive_precision_results, wasp_precision_results, hybrid_precision_results)
    plot_metric_pair("F1 Score", naive_f1_results, wasp_f1_results, hybrid_f1_results)
    #plot_metric_pair("Accuracy", naive_accuracy_results, wasp_accuracy_results, hybrid_accuracy_results)
    #plot_metric_pair("True Positives", naive_tp_results, wasp_tp_results, hybrid_tp_results, use_ylim=False)
    #plot_metric_pair("False Positives", naive_fp_results, wasp_fp_results, hybrid_fp_results, use_ylim=False)
    #plot_metric_pair("False Negatives", naive_fn_results, wasp_fn_results, hybrid_fn_results, use_ylim=False)
    #plot_metric_pair("True Negatives", naive_tn_results, wasp_tn_results, hybrid_tn_results, use_ylim=False)

    print(f"\033[90mSaving the collected metrics to {destination_folder}...\033[0m")
    print("\033[1;92mDone\033[0m\n")