import numpy as np
import matplotlib.pyplot as plt
import pandas as pd

csv_common_path = "/home/giacometti/knad/"
csv_final_path = "/home/giacometti/matching_the_high_speed_throughput/ebpf_feature_comparison/rmse_distribution/"

attack = "Mirai Botnet"

csv_file_training = csv_common_path + attack + "/Mirai_Botnet_pcap_training_rmse.csv"
df_training = pd.read_csv(csv_file_training, sep=',')
rmse_training = np.array(df_training['rmse_training'].copy()[5000:], dtype=float)
print(rmse_training[:10])
csv_file_inference = csv_common_path + attack + "/Mirai_Botnet_pcap_predictions_with_rmse.csv"
df_inference = pd.read_csv(csv_file_inference, sep=',')
rmse = np.array(df_inference['RMSE'].copy(), dtype=float)

#csv_file_inference_eBPF = csv_common_path + attack + "/Mirai_Botnet_pcap_predictions_with_rmse_eBPF.csv"
#df_inference = pd.read_csv(csv_file_inference_eBPF, sep=',')
#rmse_eBPF = np.array(df_inference['RMSE'].copy(), dtype=float)

idx_a = np.arange(len(rmse_training) + len(rmse))
#idx_b = np.arange(len(rmse_eBPF))

rmse_total = rmse_training.tolist() + rmse.tolist()

fig, ax = plt.subplots(figsize=(10, 5))

plt.plot(idx_a, rmse_total, marker=".", linewidth=1, markersize=1, label="RMSEs Kitsune")
#plt.plot(idx_b, rmse_eBPF, marker="^", linewidth=1, markersize=3, label="RMSEs eBPF")
    
plt.xlabel("Packet Index")
plt.ylabel("RMSE")
plt.title("RMSE values by packet index")
plt.legend()
plt.grid(True, alpha=0.3)
plt.tight_layout()
#ax.set_yscale("log")
plt.show()

plt.savefig(csv_final_path + attack.lower().replace(' ', '_') + "_rmse_comparison.png")
plt.close()
'''
diff = rmse - rmse_eBPF

plt.figure(figsize=(10, 4))
plt.axhline(0, linestyle="--", linewidth=1)
plt.plot(np.arange(len(diff)), diff, marker="o", linewidth=1, markersize=3)

plt.xlabel("Packet Index")
plt.ylabel("RMSE difference: Kitsune - eBPF")
plt.title("Per-index RMSE difference")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()
plt.savefig(csv_final_path + attack.lower().replace(' ', '_') + "_rmse_difference.png")
'''