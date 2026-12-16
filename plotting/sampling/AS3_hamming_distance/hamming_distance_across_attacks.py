import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt
from pathlib import Path
import numpy as np

'''
Print the distribution of Hamming distance across all attacks
'''

ATTACKS = {
    "Active Wiretap": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/active_wiretap_flow_labels_hamming.csv"
    },
    "Arp MitM": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/arp_mitm_flow_labels_hamming.csv"
    },
    "Fuzzing": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/fuzzing_flow_labels_hamming.csv"
    },
    "Mirai Botnet": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/mirai_botnet_flow_labels_hamming.csv"
    },
    "OS Scan": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/os_scan_flow_labels_hamming.csv"
    },
    "SSDP Flood": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/ssdp_flood_flow_labels_hamming.csv"
    },
    "SSL Renegotiation": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/ssl_renegotiation_flow_labels_hamming.csv"
    },
    "Syn DoS": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/syn_dos_flow_labels_hamming.csv"
    },
    "Video Injection": {
        "hd_path": "~/pipeline-for-packet-sampling/sampling_analysis/AS3_threshold/flow_labels_hamming/video_injection_flow_labels_hamming.csv"
    }
}

dfs = []

for a in ATTACKS:
    
    # Read the CSVs with (flow_ids, label, HD)
    df = pd.read_csv(str(Path(ATTACKS[a]["hd_path"]).expanduser()))

    df["attack"] = a

    # mapping the two classes as malicious and benign
    df["class"] = df["label"].map({
        1: "Malicious",
        0: "Benign"
    })

    dfs.append(df)

df_all = pd.concat(dfs, ignore_index=True)

# Remove invalid entries, if any
df_all = df_all.dropna(subset=["hamming_distance", "class"])

sns.set_theme(style="whitegrid")

fig, ax = plt.subplots(figsize=(13, 7))

# Create violin plots for every attack splitting malicious from benign packets
# locating them from 0 to 1 depending by their HD
sns.violinplot(
    data=df_all,
    x="attack",
    y="hamming_distance",
    hue="class",

    hue_order=["Malicious", "Benign"],
    order=list(ATTACKS.keys()),

    split=True,
    #inner="quartile",
    inner=None,
    cut=0,
    density_norm="width",
    bw_adjust=0.25,
    width=1.0,
    linewidth=1.0,

    palette={
        "Malicious": "#4C8AC6",
        "Benign": "#F4A259"
    },

    ax=ax
)

dataset_order = list(ATTACKS.keys())

for i, dataset in enumerate(dataset_order):

    data_dataset = df_all[df_all["attack"] == dataset]

    # Malicious median
    mal = data_dataset.loc[
        data_dataset["class"] == "Malicious",
        "hamming_distance"
    ]

    if len(mal) > 0:
        median = np.median(mal)

        ax.hlines(
            median,
            i - 0.3,
            i,
            color="#FF0000D8",
            linewidth=1.5
        )

    # Benign median
    ben = data_dataset.loc[
        data_dataset["class"] == "Benign",
        "hamming_distance"
    ]

    if len(ben) > 0:
        median = np.median(ben)

        ax.hlines(
            median,
            i,
            i + 0.3,
            color="#FF0000D8",
            linewidth=1.5
        )

# The LOO threshold reported as a red horizontal line
threshold = 0.175

ax.axhline(
    y=threshold,
    color="black",
    linestyle="--",
    linewidth=1.25,
    label=r"$\tau_H = 0.175$"
)

ax.set_xlabel("")
ax.set_ylabel("")

ax.legend(
    #title="class",
    loc="upper left",
    fontsize=14,
    frameon=True
)

ax.tick_params(axis="x", labelsize=14)
ax.tick_params(axis="y", labelsize=14)

plt.setp(
    ax.get_xticklabels(),
    rotation=30,
    ha="right",
    rotation_mode="anchor"
)

sns.despine()

plt.tight_layout()

plt.savefig("hamming_distance_violin_all_datasets.pdf", bbox_inches="tight")

plt.close()