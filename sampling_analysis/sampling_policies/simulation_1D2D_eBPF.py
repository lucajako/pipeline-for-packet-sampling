# MODULES
import os
from pathlib import Path
import time
import numpy as np
import pandas as pd
from ebpf_features.Kitsune_1D2D_eBPF.Kitsune import Kitsune
from sampling_all_policies import benchmark
from rich.progress import Progress, TimeElapsedColumn, BarColumn, TextColumn
from ebpf_features.ANN_1D2D_eBPF.KitNET import KitNET
from ebpf_features.Kitsune_1D2D_eBPF.FeatureExtractor_eBPF import *

ATTACKS = {
    "active_wiretap": {
        "ebpf_features": "~/knad_final/active_wiretap/active_wiretap_1D2D.csv",
        "per-packet_tl": "~/knad_final/active_wiretap/active_wiretap_flow_labels.csv",
        "per-flow_tl": "~/knad_final/active_wiretap/active_wiretap_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/active_wiretap/active_wiretap_predictions_noroot_ebpf.csv",
    },
    "arp_mitm": {
        "ebpf_features": "~/knad_final/arp_mitm/arp_mitm_1D2D.csv",
        "per-packet_tl": "~/knad_final/arp_mitm/arp_mitm_flow_labels.csv",
        "per-flow_tl": "~/knad_final/arp_mitm/arp_mitm_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot_ebpf.csv",
    },
    "fuzzing": {
        "ebpf_features": "~/knad_final/fuzzing/fuzzing_1D2D.csv",
        "per-packet_tl": "~/knad_final/fuzzing/fuzzing_flow_labels.csv",
        "per-flow_tl": "~/knad_final/fuzzing/fuzzing_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/fuzzing/fuzzing_predictions_noroot_ebpf.csv",
    },
    "mirai_botnet": {
        "ebpf_features": "~/knad_final/mirai_botnet/mirai_botnet_1D2D.csv",
        "per-packet_tl": "~/knad_final/mirai_botnet/mirai_botnet_flow_labels.csv",
        "per-flow_tl": "~/knad_final/mirai_botnet/mirai_botnet_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot_ebpf.csv",
    },
    "os_scan": {
        "ebpf_features": "~/knad_final/os_scan/os_scan_1D2D.csv",
        "per-packet_tl": "~/knad_final/os_scan/os_scan_flow_labels.csv",
        "per-flow_tl": "~/knad_final/os_scan/os_scan_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/os_scan/os_scan_predictions_noroot_ebpf.csv",
    },
    "ssdp_flood": {
        "ebpf_features": "~/knad_final/ssdp_flood/ssdp_flood_1D2D.csv",
        "per-packet_tl": "~/knad_final/ssdp_flood/ssdp_flood_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssdp_flood/ssdp_flood_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot_ebpf.csv",
    },
    "ssl_renegotiation": {
        "ebpf_features": "~/knad_final/ssl_renegotiation/ssl_renegotiation_1D2D.csv",
        "per-packet_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot_ebpf.csv",
    },
    "syn_dos": {
        "ebpf_features": "~/knad_final/syn_dos/syn_dos_1D2D.csv",
        "per-packet_tl": "~/knad_final/syn_dos/syn_dos_flow_labels.csv",
        "per-flow_tl": "~/knad_final/syn_dos/syn_dos_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/syn_dos/syn_dos_predictions_noroot_ebpf.csv",
    },
    "video_injection": {
        "ebpf_features": "~/knad_final/video_injection/video_injection_1D2D.csv",
        "per-packet_tl": "~/knad_final/video_injection/video_injection_flow_labels.csv",
        "per-flow_tl": "~/knad_final/video_injection/video_injection_per_flow_TL.csv",
        "prediction_ebpf": "~/knad_final/video_injection/video_injection_predictions_noroot_ebpf.csv",
    }
}

# PARAMETERS
# Limits to the number of packets to process [ useless tho... ]
packet_limit = np.inf
# KitNET settings
# Maximum number of AutoEncoders in the ensemble layer
max_AutoEncoders = 10
# Training must be done on clean traffic [ Mirai.pcap first 70K packets are fine ]
# Grace period is the sum of the packets used to train the feature mapping [ FM ] and the anomaly detector [ AD ]
FM_grace = 5000
AD_grace = 50000

# Customizes the appearance of TimeElapsedColumn in rich.progress
class WhiteTimeElapsedColumn(TimeElapsedColumn):
    def render(self, task):
        elapsed_text = super().render(task)
        elapsed_text.style = "white"
        return elapsed_text
custom_columns = [
    # Configures the progress bars
    TextColumn("[white]{task.description}"),
    WhiteTimeElapsedColumn(),
    BarColumn(),
    TextColumn("[white]{task.percentage:>3.0f}%"),
]

# Builds and runs the original version of Kitsune based on KitNET
def run_kitsune(attack_name):
    global features
    # PARAMETERS
    current_packet = 0
    predicted_labels = []
    
    try:
        # Runs Kitsune 
        print("\n\033[1;97mKitNET 🦊\033[0m")
        extractor = FE(str(Path(ATTACKS[attack_name]["ebpf_features"]).expanduser()), packet_limit)
        kitnet = KitNET(extractor.get_num_features(), max_AutoEncoders, FM_grace, AD_grace, 0.1, 0.75)
        kitsune = Kitsune(extractor, kitnet)
        start = time.time()
        # Processes the packets and visualizes the progress bars
        with Progress(*custom_columns) as progress:
            # Generates a task for each Kitsune phase
            FM_task = progress.add_task("FM Training", total=FM_grace)
            AD_task = progress.add_task("AD Training", total=AD_grace, visible=False)
            # Retrieves the number of packets extracted from the .csv file
            total_packets = kitsune.FE.packets_limit
            # Computes the total number of packets to be processed in the detection phase [ tot. packets - packets used for the training phases ]
            detection_packets = total_packets - FM_grace - AD_grace
            if detection_packets <= 0:
                print("\033[93mNo packets left to process after training 📣\033[0m\n")
                return
            DE_task = progress.add_task("Detection", total=detection_packets, visible=False)

            while True:
                current_packet += 1
                # Starts the packet analysis
                rmse, flowID, features = kitsune.process_packet()
                if rmse == -1:
                    # Non-valid RMSE...
                    break
                # Updates the progress bar
                if current_packet <= FM_grace:
                    progress.update(FM_task, completed=current_packet)
                    if current_packet == FM_grace:
                        # Makes the AD training progress bar visible
                        progress.update(AD_task, visible=True)
                elif current_packet <= FM_grace + AD_grace:
                    progress.update(AD_task, completed=current_packet - FM_grace)
                    if current_packet == FM_grace + AD_grace:
                        # Makes the detection progress bar visible
                        progress.update(DE_task, visible=True)
                else:
                    detection_progress = current_packet - FM_grace - AD_grace
                    progress.update(DE_task, completed=detection_progress)
                    #features = [-1 if np.isnan(x) else int(x) for x in features]
                    # Predicts the nature of the packets after the training phases
                    if rmse >= kitsune.AnomDetector.threshold:
                        # Stores the prediction and the flowID of the packet as a tuple
                        # [ Malicious ]
                        predicted_labels.append((1, flowID))
                    else:
                        # [ Benign ]
                        predicted_labels.append((0, flowID))

        stop = time.time()
        print(f"\033[90mElapsed time : {(stop - start) / 60:.6f} minutes\033[0m")
        # Saves the predicted labels in an external .csv file for further processing
        csv_path =  str(Path(f"~/knad_final/{attack_name}/{attack_name}_predictions_noroot_ebpf.csv").expanduser())
        print(f"\033[90mSaving predicted labels to {csv_path}\033[0m")
        pd.DataFrame(predicted_labels, columns=['KitNET Predictions', 'FlowIDs']).to_csv(csv_path, index=False)
        print("\033[1;92mDone\033[0m\n")

    except Exception as error:
        print(f"\033[1;91mError 🔥\n\033[0;90m{str(error)}\n\033[0m")

# MAIN
if __name__ == "__main__":
    print("\033[1m\nSimulator 🤖\033[0m")
    print("\033[90mSelect an option to continue\n\033[0m")
    
    # Menu
    while True:
        print("\033[97m1. Run KitNET [ \033[90mReading the eBPF from a .csv file\033[97m ]\033[0m")
        print("\033[97m2. Architecture Benchmarks\033[0m")
        print("\033[97m3. Quit\033[0m")
        user_choice = input("\n\033[97mInsert your choice [ \033[90m1 • 3\033[97m ] : \033[0m")

        # Validates the user input
        if user_choice not in ["1", "2", "3"]:
            print(f"\033[1;91mError 🔥\n\033[0;90mInvalid choice. Enter a valid number in the range\n\033[0m")
            continue

        attack_name = input("Which attack you want to test? ").lower()

        # Runs the original version of Kitsune based on KitNET and saves the predicted labels in an external .csv file for further processing
        if user_choice == "1":
            run_kitsune(attack_name)

        # Compares the performance of our experimental architectures [ Sampling and Wasp Detection ]
        elif user_choice == "2":

            # Loads per-packet groundtruth
            tl_pkt_df = pd.read_csv(str(Path(ATTACKS[attack_name]["per-packet_tl"]).expanduser()))
            tl_pkt = np.array(tl_pkt_df["label"])
            flow_ids = np.array(tl_pkt_df["flow_id"])

            # Loads per-flow groundtruth
            tl_flow_df = pd.read_csv(str(Path(ATTACKS[attack_name]["per-flow_tl"]).expanduser()))
            tl_flow = np.array(tl_flow_df)

            # Loads predictions and flow ids
            predictions_df = pd.read_csv(str(Path(ATTACKS[attack_name]["prediction_ebpf"]).expanduser()))
            predictions = np.array(predictions_df['KitNET Predictions'])

            # Use the same directory as the true labels file for benchmark output
            destination_folder = str(Path(f"~/knad_final/{attack_name}").expanduser())
            print("Calling benchmark...")
            benchmark(attack_name, predictions, flow_ids[(FM_grace + AD_grace):], tl_pkt[(FM_grace + AD_grace):], tl_flow, destination_folder, ebpf=True)

        # Quits the program
        elif user_choice == "3":
            print("\033[90mQuitting...\n\033[0m")
            exit()
