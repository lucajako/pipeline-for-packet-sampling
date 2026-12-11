/* kitsune_bridge.h */

#ifndef KITSUNE_BRIDGE_H
#define KITSUNE_BRIDGE_H

#include <stdint.h>

struct kitsune_bridge {
    int n_features;
    int fmgrace;
    int adgrace;
    uint64_t seen;

    long long int *feature_buffer;

    void *py_module;
    void *py_score_func;
};

int kitsune_bridge_init(
    struct kitsune_bridge *kb,
    const char *python_module_dir,
    int n_features,
    int maxAE,
    int FMgrace,
    int ADgrace
);

long long int *kitsune_bridge_feature_buffer(struct kitsune_bridge *kb);

int kitsune_bridge_score_current(
    struct kitsune_bridge *kb,
    double *out_score
    );

int kitsune_bridge_inference_ready(struct kitsune_bridge *kb);

void kitsune_bridge_destroy(struct kitsune_bridge *kb);

#endif