# Plotting

```
│...
├── plotting
│   ├── performance -> all the plots for the hardware analysis (network, hardware, eBPF time and packet overseering)
│   └── sampling    -> Kitsune's dataset composition + violin plot of hamming distance across Kitsune's dataset
│...
```

## performance

In all_plots.py are present 4 functions to plot network, hardware and eBPF statistics using a bootstrap approach to take into account the second-by-second sampled values as independent ones.\
The other two are a sort of utils for unifying some metrics and print the average of the values present in the graphs.

## sampling

hamming_distance_across_attacks.py -> plots the hamming distribution of benign and malicious packets via violin plots across Kitsune's dataset. (not present in the paper)\
analysis_kitsune.py -> produce the composition of the Kitsune's dataset in terms of malicious packets/flows, inter- and intra-packets delta time and other metrics to have a fine-grained set of information. (Table 6)

