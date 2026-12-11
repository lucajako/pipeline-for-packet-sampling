# pipeline-for-packet-sampling

The content of this repository has been used in the research work "Kernel-to-User-Space Pipeline for High-Speed Packet Sampling in Network Intrusion Detection Systems".

## Goal

Our objective was to extend the feature extraction of a pre-existing NIDS within the kernel of a Linux-based machine to adapt the model set in the user space to high speed leverging a packet sampling policy introduced by us.

## Repository structure

This repository is structured in this way:

```
├── hardware_performance    -> code for hardware experiments
│   ├── ...
│   └── ...
├── plotting                -> scripts for tables and graphs
│   ├── ...
│   └── ...
├── sampling_analysis       -> code for sampling analysis
│   ├── ...
│   └── ...
├── LICENSE
└── README.md
```

Every directory has his own README describing their scope and represents one of the conducted experiments in the research.

# License

This project is distributed under the MIT License. See the [LICENSE](./LICENSE) file for details.

# Third-party software

This repository incorporates source code from Kitsune, developed by Yisroel Mirsky and distributed under the MIT License.
The original Kitsune source code remains subject to its original copyright and license notices, which are preserved in sampling_analysis sub-directories.

Kitsune is described in the following publication:

Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, "Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection," NDSS, 2018.