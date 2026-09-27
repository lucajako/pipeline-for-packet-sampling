# MODULES
import os
from pathlib import Path
import time
import numpy as np
import pandas as pd
from kitsune_framework.Kitsune.Kitsune import Kitsune
from sampling_all_policies import benchmark
from rich.progress import Progress, TimeElapsedColumn, BarColumn, TextColumn
from kitsune_framework.ANN.KitNET import KitNET
from kitsune_framework.Kitsune.FeatureExtractor import *

ATTACKS = {
    "active_wiretap": {
        "pcap": "~/knad_final/active_wiretap/active_wiretap.pcapng",
        "per-packet_tl": "~/knad_final/active_wiretap/active_wiretap_flow_labels.csv",
        "per-flow_tl": "~/knad_final/active_wiretap/active_wiretap_per_flow_TL.csv",
        "prediction": "~/knad_final/active_wiretap/active_wiretap_predictions_noroot.csv",
    },
    "arp_mitm": {
        "pcap": "~/knad_final/arp_mitm/arp_mitm.pcapng",
        "per-packet_tl": "~/knad_final/arp_mitm/arp_mitm_flow_labels.csv",
        "per-flow_tl": "~/knad_final/arp_mitm/arp_mitm_per_flow_TL.csv",
        "prediction": "~/knad_final/arp_mitm/arp_mitm_predictions_noroot.csv",
    },
    "fuzzing": {
        "pcap": "~/knad_final/fuzzing/fuzzing.pcapng",
        "per-packet_tl": "~/knad_final/fuzzing/fuzzing_flow_labels.csv",
        "per-flow_tl": "~/knad_final/fuzzing/fuzzing_per_flow_TL.csv",
        "prediction": "~/knad_final/fuzzing/fuzzing_predictions_noroot.csv",
    },
    "mirai_botnet": {
        "pcap": "~/knad_final/mirai_botnet/mirai_botnet_no_cdp.pcap",
        "per-packet_tl": "~/knad_final/mirai_botnet/mirai_botnet_flow_labels.csv",
        "per-flow_tl": "~/knad_final/mirai_botnet/mirai_botnet_per_flow_TL.csv",
        "prediction": "~/knad_final/mirai_botnet/mirai_botnet_predictions_noroot.csv",
    },
    "os_scan": {
        "pcap": "~/knad_final/os_scan/os_scan.pcapng",
        "per-packet_tl": "~/knad_final/os_scan/os_scan_flow_labels.csv",
        "per-flow_tl": "~/knad_final/os_scan/os_scan_per_flow_TL.csv",
        "prediction": "~/knad_final/os_scan/os_scan_predictions_noroot.csv",
    },
    "ssdp_flood": {
        "pcap": "~/knad_final/ssdp_flood/ssdp_flood.pcap",
        "per-packet_tl": "~/knad_final/ssdp_flood/ssdp_flood_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssdp_flood/ssdp_flood_per_flow_TL.csv",
        "prediction": "~/knad_final/ssdp_flood/ssdp_flood_predictions_noroot.csv",
    },
    "ssl_renegotiation": {
        "pcap": "~/knad_final/ssl_renegotiation/ssl_renegotiation.pcap",
        "per-packet_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_flow_labels.csv",
        "per-flow_tl": "~/knad_final/ssl_renegotiation/ssl_renegotiation_per_flow_TL.csv",
        "prediction": "~/knad_final/ssl_renegotiation/ssl_renegotiation_predictions_noroot.csv",
    },
    "syn_dos": {
        "pcap": "~/knad_final/syn_dos/syn_dos.pcap",
        "per-packet_tl": "~/knad_final/syn_dos/syn_dos_flow_labels.csv",
        "per-flow_tl": "~/knad_final/syn_dos/syn_dos_per_flow_TL.csv",
        "prediction": "~/knad_final/syn_dos/syn_dos_predictions_noroot.csv",
    },
    "video_injection": {
        "pcap": "~/knad_final/video_injection/video_injection.pcapng",
        "per-packet_tl": "~/knad_final/video_injection/video_injection_flow_labels.csv",
        "per-flow_tl": "~/knad_final/video_injection/video_injection_per_flow_TL.csv",
        "prediction": "~/knad_final/video_injection/video_injection_predictions_noroot.csv",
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

# Loads the TL from a .csv file [ remember to prepare the dataset with the research tools! ]
def load_TL():
    # Retrieves the .csv file path
    TL_path = input("\nTrue labels [\033[90m .csv path \033[0m] : ")
    print("\033[90mLoading the true labels...\033[0m")
    try:
        # Loads the true labels from the first column of the .csv file
        dataframe = pd.read_csv(TL_path, header=0)
        TL = np.array(dataframe.iloc[:, 0])

        # QUESTION : ask the user if the first [ FM_grace + AD_grace ] rows of the true labels should be skipped
        skip_grace = input("Does the .csv file include labels for the packets used in training? [\033[90m y • n \033[0m] : ").strip().lower()
        if skip_grace == 'y' or skip_grace == 'yes':
            # Removes the training packets labels
            TL = TL[(FM_grace + AD_grace):]
            print(f"\033[90mSkipping the first {FM_grace + AD_grace} rows...\033[0m")
        print(f"\033[90mLoaded {len(TL)} true labels\033[0m")
        print("\033[1;92mDone\033[0m")
        return TL, TL_path
    except Exception as error:
        print(f"\033[1;91mError 🔥\n\033[0;90m{str(error)}\n\033[0m")
        exit()

def load_TL_flow():
    TL_flow_path = input("\nTrue labels [\033[90m .csv path \033[0m] : ")
    print("\033[90mLoading the true labels...\033[0m")
    try:
        # Loads the true labels from the first column of the .csv file
        dataframe = pd.read_csv(TL_flow_path, header=0)
        TL_FLOW = np.array(dataframe.iloc[:])
        print("\033[1;92mDone\033[0m")
        return TL_FLOW
    except Exception as error:
        print(f"\033[1;91mError 🔥\n\033[0;90m{str(error)}\n\033[0m")
        exit()
    return

# Loads the predictions from a .csv file
def load_predictions(true_labels):
    try:
        # Loads the predictions 
        predictions_path = input("\nPredictions [\033[90m .csv path \033[0m] : ") 
        predictions_df = pd.read_csv(predictions_path)
        # Verifies that the 'KitNET Predictions' column exists in the dataframe
        if 'KitNET Predictions' not in predictions_df.columns:
            print(f"\033[1;91mError 🔥\n\033[0;90mPredictions not found. Provide the required information\n\033[0m")
            exit()
        predictions = np.array(predictions_df['KitNET Predictions'])
        # Loads the flowIDs if required
        if 'FlowIDs' not in predictions_df.columns:
            print(f"\033[1;91mError 🔥\n\033[0;90mFlowIDs not found! Provide the required information\n\033[0m")
            exit()
        flowIDs = np.array(predictions_df['FlowIDs'])
        print("\033[90mLoading predictions...\033[0m")
        print(f"\033[90mLoaded {len(predictions)} predictions\033[0m")
        print("\033[1;92mDone\033[0m\n")
        if len(predictions) != len(true_labels):
            print(f"\033[1;93mWarning ⚠️\n\033[0;90mThe number of predictions does not match the number of true labels\n\033[0m")
        return predictions, flowIDs
    
    except Exception as error:
        print(f"\033[1;91mError 🔥\n\033[0;90m{str(error)}\n\033[0m")
        exit()
    
# Builds and runs the original version of Kitsune based on KitNET
def run_kitsune(attack_name):
    global features
    # PARAMETERS
    current_packet = 0
    predicted_labels = []
    
    try:
        # Runs Kitsune
        print("\n\033[1;97mKitNET 🦊\033[0m")
        extractor = FE(str(Path(ATTACKS[attack_name]["pcap"]).expanduser()), packet_limit)
        kitnet = KitNET(extractor.get_num_features(), max_AutoEncoders, FM_grace, AD_grace, 0.1, 0.75)
        kitsune = Kitsune(extractor, kitnet)
        start = time.time()
        # Processes the packets and visualizes the progress bars
        with Progress(*custom_columns) as progress:
            # Generates a task for each Kitsune phase
            FM_task = progress.add_task("FM Training", total=FM_grace)
            AD_task = progress.add_task("AD Training", total=AD_grace, visible=False)
            # Retrieves the number of packets extracted from the .pcap file
            total_packets = len(kitsune.FE.packets)
            # Computes the total number of packets to be processed in the detection phase [ tot. packets - packets used for the training phases ]
            detection_packets = total_packets - FM_grace - AD_grace
            if detection_packets <= 0:
                print("\033[93mNo packets left to process after training 📣\033[0m\n")
                return
            DE_task = progress.add_task("Detection", total=detection_packets, visible=False)

            while True:
                current_packet += 1
                # Starts the packet analysis
                rmse, flowID = kitsune.process_packet()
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
        csv_path = str(Path(f"~/knad_final/{attack_name}/{attack_name}_predictions_noroot.csv").expanduser())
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
        print("\033[97m1. Run KitNET [ \033[90mSingle .pcap file\033[97m ]\033[0m")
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
            # Loads the true labels
            tl_pkt, tl_path = load_TL(attack_name)
            # Loads the true labels per-flow
            tl_flow = load_TL_flow(attack_name)
            # Loads the predictions generated by KitNET and the per-packet flow ids
            predictions, flowIDs = load_predictions(tl_pkt)
            # Use the same directory as the true labels file for benchmark output
            destination_folder = str(Path(f"~/knad_final/{attack_name}/").expanduser())
            benchmark(attack_name, predictions, flowIDs, tl_pkt, tl_flow, rates=None, destination_folder=None, training_packets=FM_grace + AD_grace)

        # Quits the program
        elif user_choice == "3":
            print("\033[90mQuitting...\n\033[0m")
            exit()
