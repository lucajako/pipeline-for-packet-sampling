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

def compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow):

    # per-packet metrics 
    tp_pkt = np.sum((pred == 1) & (tl_pkt == 1))
    fp_pkt = np.sum((pred == 1) & (tl_pkt == 0))
    fn_pkt = np.sum((pred == 0) & (tl_pkt == 1))
    tn_pkt = np.sum((pred == 0) & (tl_pkt == 0))

    sampled_pkt_count = int(np.count_nonzero(sampling_mask))

    #per-flow metrics
    list_of_pkt_sampled = []
    flow_sampled_memory = {} # flow id as key, flow_sampled_counter as data
    flow_memory = {} # 0 if benign, 1 malicious

    for i, (sampled, flow, prediction) in enumerate(
        zip(sampling_mask,flow_ids,pred)
    ):

        if flow not in flow_memory:
            flow_memory[flow] = int(prediction)
        elif int(prediction) == 1:
            flow_memory[flow] = 1
        
        if sampled:

            flow_sampled_memory[flow] = (flow_sampled_memory.get(flow, 0) + 1)
            list_of_pkt_sampled.append((i,flow,prediction))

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

    return tp_pkt, fp_pkt, fn_pkt, tn_pkt, sampled_pkt_count, tp_flow, fp_flow, fn_flow, tn_flow, sampled_flow_count, list_of_pkt_sampled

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
    

def as3(pred, flow_ids, rate, tl_pkt, tl_flow, packet_bits, valid_bit_mask, warmup_pkts, tau_H, benign_prob_div):

    n_packets = len(pred)
    p0 = float(rate)

    # firewall
    nest = set()
    sampling_mask = np.zeros(n_packets, dtype=np.int8)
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

            if np.random.rand() < sample_probability:
            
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

    return compute_metrics_per_packet_and_per_flow(pred, sampling_mask, flow_ids, tl_pkt, tl_flow)

# collecting for each policies, each iteration, each sampling probability
# list of packets sent to inference + per-pkt and per-flow FN, FP, TN, TP
# PAY ATTENTION: every input numpy array has to be copied by this function (a.k.a the caller) 
def benchmark(
    predictions,flow_ids,tl_pkt,tl_flow,rates=None,iterations=2,
    destination_folder=None,
    training_packets=55000,
    warmup_pkts=100,
    tau_H=0.175,
    benign_prob_div=10.0
):
    
    if rates is None:
        rates = [0.0000025, 0.000005, 0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1]

    packet_bits, valid_bit_mask, invalid_flow_details = build_packet_bits_from_flowids(flow_ids.copy())
    print(f"Valid FlowIDs for Hamming: {int(valid_bit_mask.sum())} / {len(flow_ids)}")
    print(f"Invalid FlowIDs for Hamming: {len(invalid_flow_details)}")
    if invalid_flow_details:
        print("First 10 invalid FlowIDs:")
        for row_index, flow_id, reason in invalid_flow_details[:10]:
            print(f"  idx={row_index} flowID={flow_id} reason={reason}")

    output_path = "~/pipeline-for-packet-sampling/sampling_analysis/sampling_policies/results"
    if destination_folder is None:
        destination_folder = str(Path(output_path).expanduser())
    os.makedirs(destination_folder, exist_ok=True)

    plots_folder = str(Path(output_path).expanduser()) + "/plots"
    metrics_folder = str(Path(output_path).expanduser()) + "/metrics"
    os.makedirs(plots_folder, exist_ok=True)
    os.makedirs(metrics_folder, exist_ok=True)

    attack = input("\033[97mAttack : \033[0m").lower()
    csv_metrics_path = os.path.join(metrics_folder, f"{attack}_metrics.csv")
    csv_list_pkts_path = os.path.join(metrics_folder, f"{attack}_list_pkts.csv")

    csv_metrics = []
    csv_list_pkts = []
    
    print("\n\033[1;97mArchitecture Benchmarks 🏛️\033[0m")
    print("\033[90mStarting the benchmarking procedure...\033[0m")

    for rate in enumerate(rates):

        print(f"Sampling Rate: {rate}")

        for it in range(iterations):

            print(f"Iteration: {it}")

            ns_out = ns(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy())

            fs_out = fs(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy())

            as3_out = as3(predictions.copy(), flow_ids.copy(), rate, tl_pkt.copy(), tl_flow.copy(),
                packet_bits.copy(),valid_bit_mask.copy(),
                warmup_malicious_target=warmup_pkts,
                hamming_threshold=tau_H,
                benign_probability_divisor=benign_prob_div,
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

                "as3_tp_pkt": as3_out[0],
                "as3_fp_pkt": as3_out[1],
                "as3_fn_pkt": as3_out[2],
                "as3_tn_pkt": as3_out[3],
                "as3_sampled_pkt_count": as3_out[4],
                "as3_tp_flow": as3_out[5],
                "as3_fp_flow": as3_out[6],
                "as3_fn_flow": as3_out[7],
                "as3_tn_flow": as3_out[8],
                "as3_sampled_flow_count": as3_out[9],  
            })

            csv_list_pkts.append({
                "rate": rate,
                "iteration": it,
                "ns_list_of_pkt_sampled": json.dumps(ns_out[10]),
                "fs_list_of_pkt_sampled": json.dumps(fs_out[10]),
                "as3_list_of_pkt_sampled": json.dumps(as3_out[10]),
            })

            # to retrieve the lists
            # sampled_packets = json.loads(row["ns_list_of_pkt_sampled"])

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

    '''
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
    '''