# IMPORTS 
import os
import hashlib
import numpy as np
from . import netStat as ns
import pandas as pd
import copy

# Processes the traffic and computes the features one packet at a time
class FE:
    def __init__(self, file_path, limit=np.inf):
        self.path = file_path
        self.packets_limit = limit
        self.current_pkt_index = 0
        self.csv = None
        self.load_features() # this is a pandas dataframe containing the features extracted with eBPF
        # AfterImage settings
        maxHost = 100000000000
        maxSess = 100000000000
        self.nstat = ns.netStat(np.nan, maxHost, maxSess)

    # Loads the packets from a .pcap or .pcapng file  
    def load_features(self):
        # Loads the file
        if not os.path.isfile(self.path):
            raise FileNotFoundError(f"\033[91mFile [{self.path}] not found 🔥\033[0m")
        
        # Loads the packets
        if self.path.endswith(('.csv', '.CSV')):
            print("\033[90mLoading the traffic...\033[0m")
            self.csv = pd.read_csv(self.path)
            #print("\033[90mAre there nans?...\033[0m")
            #cols_with_nan = self.csv.isna().sum()[self.csv.isna().sum() > 0].tolist()
            #print(f"\033[90mColumns with NaN values: {cols_with_nan}\033[0m")
            #self.csv[cols_with_nan] = self.csv[cols_with_nan].fillna(0)

            self.packets_limit = min(self.packets_limit, len(self.csv.index))
            print("\033[92mDone\033[0m")
            print(f"\033[90m{len(self.csv.index)} set of features loaded\033[0m")
        else:
            raise ValueError(f"\033[91mFile {self.path} is not a csv file 🔥\033[0m")

    # Computes the feature vector for the current packet
    def read_features(self):
        # Checks if the packet index is out of bounds
        if self.current_pkt_index >= self.packets_limit:
            return [], None

        srcIP = 0
        dstIP = 0
        srcproto = 0
        dstproto = 0
        csv_row = self.csv.iloc[self.current_pkt_index]

        # Collects the features for the current packet
        list_of_features = csv_row[8:].tolist() # collecting only the features from the row
        srcIP = csv_row['src_ip']
        dstIP = csv_row['dst_ip']
        srcproto = csv_row['sport']
        dstproto = csv_row['dport']

        # Computes the flow ID
        flowID = self.compute_flowID(srcIP, dstIP, srcproto, dstproto)

        # Increments the packet index
        self.current_pkt_index += 1

        try:
            # Computes the features
            return copy.deepcopy(list_of_features), flowID
        except Exception as e:
            # Prints the occurred error
            print(f"\033[91m{e}\033[0m")  
            return [], None

    # Returns the number of features present in the feature vector
    def get_num_features(self):
        return len(self.nstat.getNetStatHeaders())
    
    # Computes the flow ID for the current packet
    def compute_flowID(self, srcIP, dstIP, srcproto, dstproto):
        return f"{srcIP}:{srcproto}_{dstIP}:{dstproto}"

    # SLL Helpers
    # Generate a synthetic MAC address 
    def _synth_mac(self, tag: str) -> bytes:
        # Deterministic, locally-administered and unicast MAC from an arbitrary tag
        h = hashlib.sha256(tag.encode('utf-8')).digest()
        mac = bytearray(h[:6])
        # Set local bit [ clear multicast bit ]
        mac[0] = (mac[0] | 0x02) & 0xFE  
        return bytes(mac)

    def _to_str_mac(self, x) -> str:
        # Convert the bytes to a readable MAC string
        if isinstance(x, (bytes, bytearray)):
            return ':'.join(f'{b:02x}' for b in x)
        s = str(x or '')
        # Normalize the string if it doesn't contain ':'
        if s and ':' not in s and len(s) in (12, 16):  
            try:
                bs = bytes.fromhex(s[:12])
                return ':'.join(f'{b:02x}' for b in bs)
            except Exception:
                pass
        return s

# Both IPs known
# Generate a synthetic pair of MAC addresses starting from the source and destination IP addresses of a packet
def ethernet_formatter(source_ip, destination_ip):
    # Input validation
    if not isinstance(source_ip, str) or not source_ip:
        raise ValueError("\033[1;91mError 🔥\n\033[0;90mSource IP address must be a non-empty string\n\033[0m")
    if not isinstance(destination_ip, str) or not destination_ip:
        raise ValueError("\033[1;91mError 🔥\n\033[0;90mDestination IP address must be a non-empty string\n\033[0m")
    # Synthesize a MAC address from an IP address using SHA-256 hashing
    # Collisions are possibile but EXTREMELY rare 
    def mac_forger(ip):
        try:
            # Create the SHA-256 hash of the IP address
            ip_bytes = ip.encode('utf-8')
            hash_bytes = hashlib.sha256(ip_bytes).digest()
            # Take the first 6 bytes for the MAC address [ 48 bits ]
            mac_bytes = bytearray(hash_bytes[:6])
            # Avoid multicast and official OUI addresses -> highlight the synthetic nature of the MAC address
            mac_bytes[0] = (mac_bytes[0] | 0x02) & 0xFE
            # Return the address as bytes 
            return bytes(mac_bytes)
        # Exception handling : log the error in the console
        except Exception as e:
            raise ValueError(f"\033[1;91mError 🔥\n\033[0;90mFailed to synthesize the MAC address for {ip}: {e}\n\033[0m")
    try:
        # Synthesize the MAC addresses for both source and destination IPs
        source_mac = mac_forger(source_ip)
        dest_mac = mac_forger(destination_ip)
        return source_mac, dest_mac
    # Exception handling : log the error in the console
    except Exception as e:
        raise ValueError(f"\033[1;91mError 🔥\n\033[0;90mFailed to synthesize the MAC addresses: {e}\n\033[0m")