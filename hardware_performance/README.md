# hardware_performance

```
│...
├── hardware_performance
│   ├── monitoring      -> bash script to collect the data for hardware performance statistics
│   ├── pipeline        -> code used to run the pipeline' steps following an ablation methodology
│   └── setup_script    -> bash scripts to set the machine in single core for the stress tests
│...
```

## monitoring

monitor_second_by_second.sh -> every second append in a CSV file the data extracted from the machine

## pipeline

There are two directory containing eBPF programs to run the pipeline step by step.
fe directory contains the header, 1D2D feature extractor, and the reader. The full pipeline can be found in kitsune_integrated.

## setup_script

backup_testbed.sh       -> to retrieve the default conditions of the machine\
revert_single_core.sh   -> to revert the single core setup\
single_core.sh          -> to configure the machine for the single core experiment
