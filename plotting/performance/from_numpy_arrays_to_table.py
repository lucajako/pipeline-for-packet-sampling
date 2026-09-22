import numpy as np

def print_latex_table(data, caption, label, column_names=None):
    rows, cols = data.shape

    if column_names is None:
        column_names = [f"Col {i+1}" for i in range(cols)]

    print(r"\begin{table}[t]")
    print(r"\centering")
    print(f"\\caption{{{caption}}}")
    print(f"\\label{{{label}}}")
    print(r"\begin{tabular}{" + "c" * cols + "}")
    print(r"\toprule")

    print(" & ".join(column_names) + r" \\")
    print(r"\midrule")

    for row in data:
        print(" & ".join(f"{value:.2f}" for value in row) + r" \\")

    print(r"\bottomrule")
    print(r"\end{tabular}")
    print(r"\end{table}")
    print()

#Means for th_rx:
throughput_rx_means =np.array([
    [2.03351273e+02, 1.25966729e+03, 6.25162366e+02, 9.67741179e+03],
    [1.94405850e+02, 1.21714118e+03, 6.19681018e+02, 9.56313412e+03],
    [1.73880130e+02, 8.11943669e+02, 5.95473801e+02, 8.04178856e+03],
    [1.12384832e+01, 2.51209328e+01, 5.76279816e+01, 1.03304179e+02],
    [4.80769066e-01, 2.22872504e-01, 4.68639499e+00, 4.48185102e+00]
])

#CIs:
throughput_rx_cis = np.array([[3.03173695e-01, 4.84169898e+00, 3.95980916e-01, 2.67108400e+01],
 [3.51031580e-01, 4.99216803e+00, 8.00946837e-01, 3.48390073e+01],
 [2.44086415e-01, 6.16442877e+00, 7.57548765e-01, 6.30223249e+01],
 [1.56383500e-01, 4.76907786e-01, 5.87808276e-01, 8.84354391e-01],
 [1.31969607e-02, 2.21576789e-03, 1.00357827e-01, 2.08618753e-01]])

#Means for th_tx:
throughput_tx_means = np.array([[1.34320809e+03, 3.73780965e+03, 6.14469757e+03, 9.83510367e+03],
 [1.28315229e+03, 3.81540556e+03, 6.09097208e+03, 9.83347607e+03],
 [1.14522439e+03, 2.84500447e+03, 5.85392134e+03, 9.81775456e+03],
 [7.65316614e+01, 8.82800943e+01, 5.51211713e+02, 9.78935080e+02],
 [4.73366632e-01, 1.16549013e+00, 1.37862260e-01, 1.63152858e+01]])
#CIs:
throughput_tx_cis = np.array([[1.97858750e+00, 2.77631380e+01, 3.88238434e+00, 1.86382615e+00],
 [2.66211707e+00, 2.29349308e+01, 3.90516813e+00, 1.87018715e+00],
 [1.41344049e+00, 4.59275631e+01, 7.53442103e+00, 6.83341067e+00],
 [1.39835039e+00, 1.69071104e+00, 5.82856207e+00, 8.47718083e+00],
 [1.40969609e-01, 1.96447325e-02, 2.82361842e-03, 2.93282018e+00]])

#Means for pps_rx:
pps_rx_means = np.array([[1.85550278e+05, 1.11768298e+06, 7.09273913e+04, 8.27261122e+05],
 [1.76800160e+05, 1.08039849e+06, 7.01831112e+04, 8.17816176e+05],
 [1.58154369e+05, 7.23278577e+05, 6.74683019e+04, 6.83422520e+05],
 [1.01372968e+04, 2.23768205e+04, 5.90373734e+03, 1.05919134e+04],
 [4.24311547e+02, 2.00021906e+02, 3.87006780e+02, 3.99255913e+02]])
#CIs:
pps_rx_cis = np.array([[2.74874049e+02, 4.30233531e+03, 7.78661063e+01, 2.19516827e+03],
 [3.13862365e+02, 4.42764186e+03, 8.44852935e+01, 2.86498358e+03],
 [2.15347719e+02, 5.34565689e+03, 7.78811160e+01, 5.19910158e+03],
 [1.40771229e+02, 4.24617250e+02, 6.30783911e+01, 9.26013876e+01],
 [1.14071955e+01, 1.97081263e+00, 8.28109933e+00, 1.76994989e+01]])

#Means for pps_tx:
pps_tx_means = np.array([[5.48460905e+05, 1.51666342e+06, 5.10335966e+05, 8.28056610e+05],
 [5.51295022e+05, 1.54722680e+06, 5.05876947e+05, 8.27394536e+05],
 [5.04633746e+05, 1.15272383e+06, 4.86213591e+05, 8.19512496e+05],
 [3.49352701e+04, 4.32770442e+04, 4.75680587e+04, 8.40771926e+04],
 [3.83232681e+02, 5.58144703e+02, 2.33944179e+02, 1.55791799e+03]])
#CIs:
pps_tx_cis = np.array([[7.06855619e+02, 1.12124077e+04, 3.21977355e+02, 3.78966700e+02],
 [6.08579321e+02, 9.27105223e+03, 6.46305665e+02, 3.75260559e+02],
 [3.98382002e+02, 1.83857031e+04, 6.25452630e+02, 5.85110322e+02],
 [6.03469972e+02, 8.26538299e+02, 4.99236311e+02, 7.28588765e+02],
 [5.47105272e+01, 7.95143103e+00, 4.94385070e+00, 2.42083332e+02]])

# [raw_iperf3, header, fe, reader, full_nids]
# [128, 128_offloads, 1500, 1500_offloads] per each step


column_names = [
    "128",
    "128_offloads",
    "1500",
    "1500_offloads"
]

row_names = [
    "Raw",
    "Header",
    "FE",
    "Reader",
    "Full NIDS"
]

print_latex_table(
    throughput_rx_means,
    "Average RX throughput [Mbps]",
    "tab:throughput_rx",
    column_names
)

print_latex_table(
    throughput_tx_means,
    "Average TX throughput [Mbps]",
    "tab:throughput_tx",
    column_names
)

print_latex_table(
    pps_rx_means,
    "Average RX packet rate [pps]",
    "tab:pps_rx",
    column_names
)

print_latex_table(
    pps_tx_means,
    "Average TX packet rate [pps]",
    "tab:pps_tx",
    column_names
)



#Processing step: raw_iperf3 with 128, 128_off,1500,1500_off scenarios
# user, system, softIRQ, eBPF CPU
column_names_cpu = [
    "User",
    "System",
    "SoftIRQ",
    "eBPF CPU"
]

cpu_data_iperf3 = np.array([
    [0.08, 15.67, 72.77, 0.00],
    [0.34, 13.86, 25.88, 0.00],
    [0.12, 61.34, 38.54, 0.00],
    [0.62, 33.29, 33.51, 0.00]
])

print_latex_table(
    cpu_data_iperf3,
    "Average CPU usage iperf3 [%]",
    "tab:cpu_iperf3",
    column_names_cpu
)
# Processing step: eBPF
cpu_dec_header = np.array([
    [0.06, 21.46, 72.31, 0.63],
    [0.33, 13.64, 25.14, 3.07],
    [0.12, 61.13, 38.41, 0.35],
    [0.66, 34.19, 35.00, 2.68]
])

print_latex_table(
    cpu_dec_header,
    "Average CPU usage header [%]",
    "tab:cpu_header",
    column_names_cpu
)

# Processing step: eBPF_FE
cpu_dec_fe = np.array([
    [0.04, 12.42, 75.86, 8.40],
    [0.39,  9.93, 16.49, 36.63],
    [0.12, 59.30, 37.01, 3.57],
    [0.49, 29.57, 24.56, 33.93]
])

print_latex_table(
    cpu_dec_fe,
    "Average CPU usage FE [%]",
    "tab:cpu_fe",
    column_names_cpu
)

# Processing step: eBPF_FR
cpu_dec_reader = np.array([
    [0.27, 1.39, 6.01, 1.11],
    [0.83, 2.54, 3.78, 2.36],
    [0.21, 5.19, 4.58, 0.69],
    [0.64, 2.96, 2.03, 1.16]
])

print_latex_table(
    cpu_dec_reader,
    "Average CPU usage Reader [%]",
    "tab:cpu_reader",
    column_names_cpu
)

# Processing step: eBPF_Kitsune
cpu_dec_fullnids = np.array([
    [35.94, 0.16, 0.18, 0.28],
    [16.56, 0.11, 0.10, 0.12],
    [32.00, 0.15, 0.12, 0.25],
    [31.49, 0.17, 0.16, 0.25]
])

print_latex_table(
    cpu_dec_fullnids,
    "Average CPU usage Kitsune [%]",
    "tab:cpu_fullnids",
    column_names_cpu
)

##### ebpf CPU cost analysis #####

#Means for avg_ns_per_run:
avg_ns_per_run = np.array([[   0,            0,            0,            0,        ],
 [  35.53270375,   28.42446855,   49.37536117,   32.74017268],
 [ 530.94351159,  506.29760164,  529.54017452,  496.88013883],
 [1097.23960753, 1106.19715464, 1186.35935415, 1094.42633979],
 [6627.03090841, 6791.78721777, 6585.44563409, 6618.52812828]])



#Means for coverage_ratio:
coverage_ratio = np.array([[ 0.,          0.,          0.,          0.        ],
 [-2.20444481, -0.4285183,  -1.81322926,  0.80286243],
 [-1.91772431, -0.90382888, -1.83627538,  0.0270568 ],
 [ 0.75269828, -0.91899543,  3.14656797, -0.05887738],
 [ 0.31337572, 19.59118747,  1.7503945,   1.57121493]])

print_latex_table(
    avg_ns_per_run,
    "Average eBPF execution time [ns]",
    "tab:avg_ns_per_run",
    column_names
)

print_latex_table(
    coverage_ratio,
    "Average eBPF coverage ratio [%]",
    "tab:coverage_ratio",
    column_names
)

#### hardware offload CPU cost analysis ####

#Means for power_W:
power_W_means = np.array(
[[13.64146066,  9.04691368, 14.01883696, 12.05134453],
 [13.2027241,   9.45486801, 13.80643633, 12.83642843],
 [12.96628507, 12.54306634, 13.47070706, 14.60663411],
 [ 4.52991717,  6.99391208,  4.6095266,   5.5976346 ],
 [ 7.92506899,  4.73187598,  6.86856709,  7.00004319]])

#Means for p_w_gbit:
power_W_per_gbit_means = np.array(
[[8.82537861e+00, 1.83734968e+00, 2.07096499e+00, 6.18436150e-01],
 [8.93902398e+00, 1.90373818e+00, 2.05791718e+00, 6.62918416e-01],
 [9.83246141e+00, 3.48229667e+00, 2.08926988e+00, 8.18898501e-01],
 [1.30388287e+04, 7.61117392e+04, 8.06414244e+00, 5.27840686e+00],
 [1.40464100e+05, 9.85671729e+05, 7.93485157e+04, 2.07526004e+05]])

print_latex_table(
    power_W_means,
    "Average energy consumption [Wh]",
    "tab:power_W",
    column_names
)

print_latex_table(
    power_W_per_gbit_means,
    "Average energy consumption per Gbps [Wh/Gbps]",
    "tab:power_W_per_gbit",
    column_names
)

#Means for busy_pct:
busy_cpu_means = np.array(
[[ 88.51931513,  40.09728473,  99.99971655,  67.43398503],
 [ 94.4650369,   42.18873021,  99.99971942,  72.53419172],
 [ 96.71648607,  63.44639442, 100.,          88.54692734],
 [  8.80457907,   9.53125975,  10.6813694,    6.79895895],
 [ 36.55598261,  16.89666896,  32.51584257,  32.07346593]])

print_latex_table(
    busy_cpu_means,
    "Average CPU busy percentage [%]",
    "tab:busy_cpu",
    column_names
)