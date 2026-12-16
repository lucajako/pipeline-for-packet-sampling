#ifndef ARRAYFEATURE_H
#define ARRAYFEATURE_H

/*
    To store the features for the eBPF vs Kitsune features comparsion
 */

//IPv4 -> 4 bytes
//IPv6 -> 16 bytes
//MAC -> 6 bytes
//2^22 = 4194304
//2^21 = 2097152
//2^20 = 1048576
//2^19 = 524288
//2^18 = 262144
//2^17 = 131072

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct packet_infos_and_features_t);
    __uint(max_entries, 4194304);
} arrayfeature SEC(".maps");

#endif