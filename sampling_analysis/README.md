# Sampling analysis

```
│...
├── sampling_analysis       
│   ├── AS3_threshold           -> how we retrieve the cross-validated similarity threshold
│   ├── ebpf_feature_extraction -> code for the in-kernel feature extraction
│   └── sampling_policies       -> how we simulate the sampling strategies (NS, FS, AS and AS3), and obtain the results
│...
```

## AS3 Threshold

This directory contains several Python scripts to create per-flow GT, a per-packet GT with hamming distance respect to the malicious prototype, the obtained results, and the final output used in the research paper.

The execution order is the following:

creating_flow_labels.py             -> flow_labels
per_flow_TL.py                      -> per_flow_TL
computing_flow_label_threshold.py   -> flow_labels_hamming
metrics_by_threshold.py             -> threhsold_results
crossval_threshold.py               -> printing Table 4

Everything is set to store all the produced CSVs in AS3_threshold directory.
Pay attention to adjust the absolute path of the downloaded Kitsune's dataset and per-packet GTs inside the code!

To execute one program:

```bash
python3 <program_name>.py
```

## eBPF feature extraction

In this directory, there are the header files with the data structures used by our eBPF feature extractor, the eBPF program, user-space program, two scripts to set the machine for the feature extraction and a makefile to inject the eBPF program on the desired interface (that you have to adjust inside the code!).

We relied on vmlinux.h, bpftool, and libbpf to build our program.

To execute the bash scripts:

```bash
./ebpf_config_correctness.sh
```

To inject the eBPF program:
```bash
make arrayfeature_1D2D_testing_results
```

## Sampling policies

Our sampling analysis is based on the usage of Kitsune and its neural network, called KitNET, for the anomaly detection part. We built a framework around them to utilize Kitsune as it is, and KitNET providing features extracted by eBPF.

sampling_all_policies.py -> contains the benchmark function to run the policies\
simulation.py            -> to run Kitsune\
simulation_1D2D_eBPF     -> to run KitNET with eBPF features\
compute_outcome.py       -> there are 4 functions\
  compute_outcomes(): to compute for each policy the harmonic metrics\
  plot_metrics(): to plot HBA and other harmonic metrics\
  similarity_fuction_problem(): comparison between AS3 with $\alpha$=5,10 and AS (AS3 with $\alpha$=1) (Table 5)\
  operational_problem(): to solve the operational research problem (Table 7)