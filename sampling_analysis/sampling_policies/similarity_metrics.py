import json
from pathlib import Path

import numpy as np
import pandas as pd

ATTACKS = {
    "active_wiretap": {
        "prediction": "~/knad_final/active_wiretap/active_wiretap_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/active_wiretap/active_wiretap_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/active_wiretap/active_wiretap_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/active_wiretap/active_wiretap_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/active_wiretap/active_wiretap_list_pkts_it_10_ebpf.csv",
    },
    "arp_mitm": {
        "prediction": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/arp_mitm/arp_mitm_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/arp_mitm/arp_mitm_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/arp_mitm/arp_mitm_list_pkts_it_10_ebpf.csv",
    },
    "fuzzing": {
        "prediction": "~/knad_final/fuzzing/fuzzing_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/fuzzing/fuzzing_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/fuzzing/fuzzing_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/fuzzing/fuzzing_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/fuzzing/fuzzing_list_pkts_it_10_ebpf.csv",
    },
    "mirai_botnet": {
        "prediction": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/mirai_botnet/mirai_botnet_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/mirai_botnet/mirai_botnet_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/mirai_botnet/mirai_botnet_list_pkts_it_10_ebpf.csv",
    },
    "os_scan": {
        "prediction": "~/knad_final/os_scan/os_scan_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/os_scan/os_scan_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/os_scan/os_scan_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/os_scan/os_scan_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/os_scan/os_scan_list_pkts_it_10_ebpf.csv",
    },
    "ssdp_flood": {
        "prediction": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/ssdp_flood/ssdp_flood_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/ssdp_flood/ssdp_flood_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/ssdp_flood/ssdp_flood_list_pkts_it_10_ebpf.csv",
    },
    "ssl_renegotiation": {
        "prediction": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/ssl_renegotiation/ssl_renegotiation_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/ssl_renegotiation/ssl_renegotiation_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/ssl_renegotiation/ssl_renegotiation_list_pkts_it_10_ebpf.csv",
    },
    "syn_dos": {
        "prediction": "~/knad_final/syn_dos/syn_dos_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/syn_dos/syn_dos_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/syn_dos/syn_dos_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/syn_dos/syn_dos_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/syn_dos/syn_dos_list_pkts_it_10_ebpf.csv",
    },
    "video_injection": {
        "prediction": "~/knad_final/video_injection/video_injection_predictions_noroot.csv",
        "prediction_ebpf": "~/knad_final/video_injection/video_injection_predictions_noroot_ebpf.csv",
        "gt": "~/knad_final/video_injection/video_injection_flow_labels.csv",
        "list_pkts_sampled": "~/knad_final/video_injection/video_injection_list_pkts_it_10.csv",
        "list_pkts_sampled_ebpf": "~/knad_final/video_injection/video_injection_list_pkts_it_10_ebpf.csv",
    }
}

def analyze_eligibility(gt_packets, kitnet_prediction, sampled_packets):
    
    gt = gt_packets
    kit_pred = kitnet_prediction

    gt = gt[55000:].reset_index(drop=True).reset_index(names="index")
    kit_pred = kit_pred.reset_index(drop=True).reset_index(names="index")

    # All sampled packet indices
    sampled_ids = pd.Index(sampled_packets["index"])

    assert gt.index[0] == kit_pred.index[0] == 0, "GT and KitNET predictions must start at index 0"
    assert gt.index.equals(kit_pred.index), "GT and KitNET indices are not aligned"
    assert sampled_ids.isin(gt.index).all(), "Some sampled indices are missing from GT"
    assert len(gt) == len(kit_pred), "GT and KitNET have different lengths"

    # First sampled packet of each flow, including warmup
    # storing the location of those packets
    first_sample_gt = (
        gt.loc[
            gt["index"].isin(sampled_ids),
            ["flow_id", "index"]
        ]
        .groupby("flow_id")["index"]
        .min()
    )

    first_sample_kit_pred = (
        kit_pred.loc[
                    kit_pred["index"].isin(sampled_ids),
                    ["FlowIDs", "index"]
                ]
                .groupby("FlowIDs")["index"]
                .min()
    )

    gt["first_sample"] = gt["flow_id"].map(first_sample_gt)
    kit_pred["first_sample"] = kit_pred["FlowIDs"].map(first_sample_kit_pred)

    # Never sampled flows have first_sample = infinity
    gt["first_sample"] = gt["first_sample"].fillna(np.inf)
    kit_pred["first_sample"] = kit_pred["first_sample"].fillna(np.inf)

    # First similarity index
    predictions_gt = gt.loc[sampled_ids, "label"]
    predictions_kit_pred = kit_pred.loc[sampled_ids, "KitNET Predictions"]

    # Indices of sampled packets classified as malicious
    malicious_indices_gt = predictions_gt[predictions_gt == 1].index
    malicious_indices_kit_pred = predictions_kit_pred[predictions_kit_pred == 1].index

    # Index of the 100th malicious sampled packet
    first_similarity_index_gt = (
            malicious_indices_gt[99] if len(malicious_indices_gt) >= 100 else None
        )
    
    first_similarity_index_kit_pred = (
        malicious_indices_kit_pred[99] if len(malicious_indices_kit_pred) >= 100 else None
    )

    if first_similarity_index_gt is not None:
        first_similarity_index_gt += 1

    if first_similarity_index_kit_pred is not None:
        first_similarity_index_kit_pred += 1

    # Packets post warm-up threshold have an index greater or equal than
    # the first similarity index + 1
    gt["post"] = gt["index"] >= first_similarity_index_gt
    kit_pred["post"] = kit_pred["index"] >= first_similarity_index_kit_pred

    # Eligible before the sampling decision
    # a post packet AND before the first_simple
    gt["eligible"] = (
        gt["post"]
        & (gt["index"] <= gt["first_sample"])
    )
    kit_pred["eligible"] = (
        kit_pred["post"]
        & (kit_pred["index"] <= kit_pred["first_sample"])
    )

    # Sampled packets
    gt["sampled"] = gt["index"].isin(sampled_ids)
    kit_pred["sampled"] = kit_pred["index"].isin(sampled_ids)

    # Directly selected by similarity -> eligible + sampled
    gt["similarity_sampled"] = gt["eligible"] & gt["sampled"]
    kit_pred["similarity_sampled"] = kit_pred["eligible"] & kit_pred["sampled"]

    # Flows activated by similarity
    sim_flows_gt = set(
        gt.loc[gt["similarity_sampled"], "flow_id"]
    )

    sim_flows_kit_pred = set(
        kit_pred.loc[kit_pred["similarity_sampled"], "FlowIDs"]
    )
    
    # Subsequent adaptive samples from these flows
    # -> sampled + flow activated by similarity + index post first sampling
    gt["adaptive_after_similarity"] = (
        gt["sampled"]
        & gt["flow_id"].isin(sim_flows_gt)
        & (gt["index"] > gt["first_sample"])
    )

    kit_pred["adaptive_after_similarity"] = (
        kit_pred["sampled"]
        & kit_pred["FlowIDs"].isin(sim_flows_kit_pred)
        & (kit_pred["index"] > kit_pred["first_sample"])
    )

    return kit_pred


def main(iterations):

    for a in ATTACKS:

        print(f"Running opportunity similarity analysis for {a} attack leveraging eBPF with p0 = 1")
        
        pred = pd.read_csv(str(Path(ATTACKS[a]["prediction_ebpf"]).expanduser()))
        gt = pd.read_csv(str(Path(ATTACKS[a]["gt"]).expanduser()))
        df = pd.read_csv(str(Path(ATTACKS[a]["list_pkts_sampled_ebpf"]).expanduser()))

        sampled_packets = {}

        for row in df.itertuples(index=False):

            rate = row.rate
            iteration = int(row.iteration)

            if rate not in sampled_packets:
                sampled_packets[rate] = {}

            # the entire list of sampled packets at that rate and iteration
            sampled_packets[rate][iteration] = pd.DataFrame(
                json.loads(row.as3_amp_exp_10_list_of_pkts),
                columns=["index", "as3_prob", "uniform_prob"]
            )

        metrics = {}

        for it in range(iterations):
            
            metrics[it] = {}

            df = analyze_eligibility(
                gt.copy(),
                pred.copy(),
                sampled_packets[1][it].copy()
            )

            metrics[it]["N_post"] = int(df["post"].sum())
            metrics[it]["N_E"] = int(df["eligible"].sum())
            metrics[it]["N_S"] = int(df["similarity_sampled"].sum())
            metrics[it]["N_KS"] = int(df["adaptive_after_similarity"].sum())

            metrics[it]["O_S"] = metrics[it]["N_E"] / metrics[it]["N_post"] if metrics[it]["N_post"] else np.nan
            metrics[it]["C_S"] = metrics[it]["N_S"] / df["sampled"].sum()
            metrics[it]["C_S_influence"] = (metrics[it]["N_S"] + metrics[it]["N_KS"]) / df["sampled"].sum()

            metrics[it]["N_postM"] = int((df["post"] & df["KitNET Predictions"].eq(1)).sum())
            metrics[it]["N_postB"] = int((df["post"] & df["KitNET Predictions"].eq(0)).sum())

            metrics[it]["N_EM"] = int((df["eligible"] & df["KitNET Predictions"].eq(1)).sum())
            metrics[it]["N_EB"] = int((df["eligible"] & df["KitNET Predictions"].eq(0)).sum())

            metrics[it]["N_SM"] = int((df["similarity_sampled"] & df["KitNET Predictions"].eq(1)).sum())
            metrics[it]["N_SB"] = int((df["similarity_sampled"] & df["KitNET Predictions"].eq(0)).sum())

            metrics[it]["r_M"] = metrics[it]["N_SM"] / metrics[it]["N_EM"] if metrics[it]["N_EM"] else np.nan
            metrics[it]["r_B"] = metrics[it]["N_SB"] / metrics[it]["N_EB"] if metrics[it]["N_EB"] else np.nan

            metrics[it]["S_S"] = metrics[it]["r_M"] / metrics[it]["r_B"] if metrics[it]["r_B"] else np.nan

            metrics[it]["P_SM"] = metrics[it]["N_SM"] / metrics[it]["N_S"] if metrics[it]["N_S"] else np.nan

            metrics[it]["O_SM"] = metrics[it]["N_EM"] / metrics[it]["N_postM"] if metrics[it]["N_postM"] else np.nan
            metrics[it]["O_SB"] = metrics[it]["N_EB"] / metrics[it]["N_postB"] if metrics[it]["N_postB"] else np.nan

        # print mean and std_dev
        for m in ["N_post", "N_E", "N_S", "N_KS", "O_S", "C_S", "C_S_influence", "N_postM", "N_postB", "N_EM", "N_EB", "N_SM", "N_SB", "r_M", "r_B", "S_S", "P_SM", "O_SM", "O_SB"]:
            values = [metrics[it][m] for it in range(10)]

            mean = np.mean(values)
            std = np.std(values, ddof=1)

            print(f"{m} = {mean:.4f} ± {std:.4f}")

    return

if __name__ == "__main__":
    main(iterations=10)