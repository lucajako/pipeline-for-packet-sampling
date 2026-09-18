#ifndef MY_EBPF_DATATYPE_H
#define MY_EBPF_DATATYPE_H

//IPv4 -> 4 bytes
//IPv6 -> 16 bytes
//MAC -> 6 bytes
//2^20 = 1048576
//2^19 = 524288
//2^18 = 262144
//2^17 = 131072

/*********************\
|   DATA STRUCTURES   |
\*********************/


// 4 HASH TABLE: one per each stream catalogation (Host Table) -> statistics for 1D features
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_channel_jitter_t);
    __type(value, struct all_dumped_IS_t);
} channel_jitter_map SEC(".maps"); // srcIP + dstIP (Channel jitter)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_MI_t);
    __type(value, struct all_dumped_IS_t);
} MI_map SEC(".maps"); // srcMAC + srcIP (MI)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_channel_t);
    __type(value, struct all_dumped_IS_t);
} channel_map SEC(".maps"); // srcIP + dstIP (Channel)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_socket_t);
    __type(value, struct all_dumped_IS_t);
} socket_map SEC(".maps"); // srcIP + sport + dstIP + dport (Socket)

// 2 SUPPORT HASH TABLE: to collect the SR of the streams -> statistics for 2D features
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_channel_t);
    __type(value, struct all_support_dumped_IS_t);
} IP_map SEC(".maps"); // srcIP + dstIP (Channel)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct key_socket_t);
    __type(value, struct all_support_dumped_IS_t);
} IPport_map SEC(".maps"); // srcIP + sport + dstIP + dport (Socket)


// NO-STACK TABLE: to contain the parsed information, without the usage of the stack
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct pointers_t);
    __uint(max_entries, 1);
} pointers_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct all_key_t);
    __uint(max_entries, 1);
} keys_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct all_key_support_t);
    __uint(max_entries, 1);
} keys_support_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct decay_factor_t);
    __uint(max_entries, 1);
} decay_factor_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct all_residual_t);
    __uint(max_entries, 1);
} residuals_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct support_dumped_IS_t);
    __uint(max_entries, 1);
} support_dis_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct lambda_t);
    __uint(max_entries, 1);
} lambda_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct performance_t);
    __uint(max_entries, 1);
} packet_number_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct all_dumped_IS_t);
    __uint(max_entries, 1);
} all_dsi_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct all_support_dumped_IS_t);
    __uint(max_entries, 1);
} supp_dsi_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct mean_and_std_dev_t);
    __uint(max_entries, 1);
} mean_and_std_dev_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct packet_infos_and_features_t);
    __uint(max_entries, 1);
} packet_infos_and_features_map SEC(".maps");


// USER-to-KERNEL-space: a ring buffer to share current packet's features to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 12);  // 1<<12 == 4096 which is the minimium size 
} packet_and_features_ring SEC(".maps");

#endif // MY_EBPF_DATATYPE_H