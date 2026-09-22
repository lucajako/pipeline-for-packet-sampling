import pandas as pd
import os

scenarios = ["128", "128_offloads", "1500", "1500_offloads"]
pipeline_steps = ["raw_iperf3", "ebpf_header", "ebpf_fe", "ebpf_fr", "ebpf_kitsune"]

for scenario in scenarios:
    
    for step in pipeline_steps:

        df_cpu_states = pd.read_csv(os.path.join(os.path.dirname(__file__), f'../data/{scenario}/{step}/cpu_states.csv'))
        #df_cpu_states = pd.concat([df_cpu_states, df], ignore_index=True)

        df_net = pd.read_csv(os.path.join(os.path.dirname(__file__), f'../data/{scenario}/{step}/net.csv'))
        #df_net = pd.concat([df_net, df], ignore_index=True)

        df_power = pd.read_csv(os.path.join(os.path.dirname(__file__), f'../data/{scenario}/{step}/power.csv'))
        #df_power = pd.concat([df_power, df], ignore_index=True)

        df_bpf = pd.read_csv(os.path.join(os.path.dirname(__file__), f'../data/{scenario}/{step}/bpf.csv'))
        #df_bpf = pd.concat([df_bpf, df], ignore_index=True)

        df_all_stats = pd.DataFrame()
        df_all_stats = pd.concat([
            df_cpu_states,
            df_net[['rx_packets','rx_bytes','rx_drops','tx_packets','tx_bytes','tx_drops','rx_pps','tx_pps','rx_gbps','tx_gbps']],
            df_power[['energy_J','power_W']],
            df_bpf[['delta_run_time_ns','delta_run_cnt','bpf_cpu_pct','avg_ns_per_run']]
        ], axis=1)

        df_all_stats.to_csv(os.path.join(os.path.dirname(__file__), f'../data/{scenario}/{step}/all_stats.csv'), index=False)