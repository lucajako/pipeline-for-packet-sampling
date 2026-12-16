import argparse
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

'''

'''

ATTACKS = {
    "active_wiretap": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/active_wiretap_result_thresholds.csv"
    },
    "arp_mitm": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/arp_mitm_result_thresholds.csv"
    },
    "fuzzing": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/fuzzing_result_thresholds.csv"
    },
    "mirai_botnet": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/mirai_botnet_result_thresholds.csv"
    },
    "os_scan": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/os_scan_result_thresholds.csv"
    },
    "ssdp_flood": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/ssdp_flood_result_thresholds.csv"
    },
    "ssl_renegotiation": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/ssl_renegotiation_result_thresholds.csv"
    },
    "syn_dos": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/syn_dos_result_thresholds.csv"
    },
    "video_injection": {
        "result_threshold_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/threshold_results/video_injection_result_thresholds.csv"
    }
}

THRESHOLDS = [0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.275, 0.3, 0.325, 0.35, 0.375, 0.4, 0.425, 0.45, 0.475, 0.5]


# Plot the metrics' distribution vs Hamming distance threshold
def plot_results(a, title, thresholds, precision, recall, f1, accuracy, balanced_accuracy, fpr):

    fig, ax = plt.subplots(figsize=(10,6))

    plt.rcParams.update({"font.size": 22})
    plt.title(f"{title}", fontsize=26)

    ax.plot(thresholds, accuracy, marker="o", label="Accuracy")
    ax.plot(thresholds, precision, marker="s", label="Precision")
    ax.plot(thresholds, recall, marker="^", label="Recall / TPR")
    ax.plot(thresholds, f1, marker="D", label="F1-score")
    ax.plot(thresholds, fpr, marker="x", label="FPR")
    ax.plot(thresholds, balanced_accuracy, marker=".", label="Balanced Accuracy")

    ax.set_xscale("linear")
    ax.set_xlabel("Hamming Distance Threshold",fontweight="semibold", labelpad=10, fontsize=24)
    ax.set_ylabel("Score",fontweight="semibold", labelpad=10, fontsize=24)

    ax.set_ylim(0, 1.05)

    ax.grid(True, alpha=0.3, linestyle=":", color="gray")

    ax.legend(framealpha=1, facecolor="white", edgecolor="lightgray", fontsize=14)

    fig.tight_layout()

    output_path = f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/{title}.pdf"
    print(f"Plotting results into {output_path}")
    plt.savefig(str(Path(output_path).expanduser()))
    plt.close()

    return

# Compute per-packet and per-flow metrics to visualize the possible presence of unbalances in the metrics
def compute_balanced_accuracy(a):

    th_res = pd.read_csv(str(Path(ATTACKS[a]["result_threshold_path"]).expanduser()))

    thresholds = th_res["threshold"].to_numpy()
    tp = th_res["tp"].to_numpy()
    fp = th_res["fp"].to_numpy()
    tn = th_res["tn"].to_numpy()
    fn = th_res["fn"].to_numpy()

    tp_flow = th_res["tp_flow"].to_numpy()
    fp_flow = th_res["fp_flow"].to_numpy()
    tn_flow = th_res["tn_flow"].to_numpy()
    fn_flow = th_res["fn_flow"].to_numpy()

    # per-packet
    precision = np.divide(tp, tp + fp, out=np.zeros_like(tp,dtype=float),where=(tp+fp)!= 0)
    recall = np.divide(tp, tp + fn, out=np.zeros_like(tp, dtype=float),where=(tp+fn)!=0)
    f1 = np.divide(2 * (precision * recall), (precision + recall), out=np.zeros_like(2 * (precision * recall), dtype=float),where=(precision + recall)!=0)
    accuracy = np.divide( (tp + tn), (tp + tn + fp + fn), out=np.zeros_like(tp+tn, dtype=float),where=(tp + tn + fp + fn)!=0) 
    balanced_accuracy = (recall + np.divide(tn,(tn+fp),out=np.zeros_like(tn, dtype=float),where=(tn+fp)!=0) ) / 2
    fpr = np.divide(fp, (fp + tn),out=np.zeros_like(fp, dtype=float),where=(fp+tn)!=0)

    # per-flow
    precision_flow = np.divide(tp_flow, tp_flow + fp_flow, out=np.zeros_like(tp_flow,dtype=float),where=(tp_flow+fp_flow)!= 0)
    recall_flow = np.divide(tp_flow, tp_flow + fn_flow, out=np.zeros_like(tp_flow, dtype=float),where=(tp_flow+fn_flow)!=0)
    f1_flow = np.divide(2 * (precision_flow * recall_flow), (precision_flow + recall_flow), out=np.zeros_like(2 * (precision_flow * recall_flow), dtype=float),where=(precision_flow + recall_flow)!=0)
    accuracy_flow = np.divide( (tp_flow + tn_flow), (tp_flow + tn_flow + fp_flow + fn_flow), out=np.zeros_like(tp_flow+tn_flow, dtype=float),where=(tp_flow + tn_flow + fp_flow + fn_flow)!=0) 
    balanced_accuracy_flow = (recall_flow + np.divide(tn_flow,(tn_flow+fp_flow),out=np.zeros_like(tn_flow, dtype=float),where=(tn_flow+fp_flow)!=0) ) / 2
    fpr_flow = np.divide(fp_flow, (fp_flow + tn_flow),out=np.zeros_like(fp_flow, dtype=float),where=(fp_flow+tn_flow)!=0)

    # Check the metrics: the per-packet are good but the Kitsune dataset is unbalanced
    # So we opted for compbining the per-packet with the per-flow ones
    #plot_results(a, f"{a} per-packet", thresholds, precision, recall, f1, accuracy, balanced_accuracy, fpr)
    #plot_results(a, f"{a} per-flow", thresholds, precision_flow, recall_flow, f1_flow, accuracy_flow, balanced_accuracy_flow, fpr_flow)
    
    harmonic_ba = np.divide(2*balanced_accuracy*balanced_accuracy_flow, balanced_accuracy + balanced_accuracy_flow, out=np.zeros_like(balanced_accuracy, dtype= float), where=(balanced_accuracy + balanced_accuracy_flow) != 0)
    
    # Appending the metrics into csv
    # per-packet metrics
    th_res["precision"] = np.round(precision,4)
    th_res["recall"] = np.round(recall,4)
    th_res["f1"] = np.round(f1,4)
    th_res["accuracy"] = np.round(accuracy,4)
    th_res["balanced_accuracy"] = np.round(balanced_accuracy,4)
    th_res["fpr"] = np.round(fpr,4)

    # per-flow metrics
    th_res["precision_flow"] = np.round(precision_flow,4)
    th_res["recall_flow"] = np.round(recall_flow,4)
    th_res["f1_flow"] = np.round(f1_flow,4)
    th_res["accuracy_flow"] = np.round(accuracy_flow,4)
    th_res["balanced_accuracy_flow"] = np.round(balanced_accuracy_flow,4)
    th_res["fpr_flow"] = np.round(fpr_flow,4)

    # HBA
    th_res["harmonic_balanced_accuracy"] = np.round(harmonic_ba,4)
    
    output_path = f"~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/balanced_accuracy/{a}_th_metrics.csv"
    print(f"Writing final evaluations to {output_path}")
    th_res.to_csv(str(Path(output_path).expanduser()), index=False)

    return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", "-a", type=str, default=None)

    args = parser.parse_args()

    if args.attack:
        print(f"Analyzing dataset: {args.attack}\n")
        compute_balanced_accuracy(args.attack)
    else:
        print("error...write the name of a valid attack: python3 final_evaluation.py -a <attack_name>")

    return

if __name__ == "__main__":
    main()