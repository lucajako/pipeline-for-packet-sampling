#ifndef MY_DATATYPE_H
#define MY_DATATYPE_H

#define LAMBDAS 5
// 1 -> nanoseconds
// 1000 -> microseconds
// 1000000 -> milliseconds
// 1000000000 -> seconds


/************\
|  POINTERS  |
\************/
/*
struct __attribute__((packed)) arphdr {
    uint16_t ar_hrd;                // Format of hardware address.  
    uint16_t ar_pro;                // Format of protocol address.
    uint8_t ar_hln;                // Length of hardware address.
    uint8_t ar_pln;                // Length of protocol address.
    uint16_t ar_op;                // ARP opcode (command).
    uint8_t __ar_sha[6];        /7 Sender hardware address.
    uint32_t __ar_sip;                // Sender IP address.
    uint8_t __ar_tha[6];        /7 Target hardware address.
    uint32_t __ar_tip;                // Target IP address.
};
*/
struct pointers_t {
    struct ethhdr *eth;
    struct iphdr *iph;
    struct tcphdr *tcph;
    struct udphdr *udph;
    struct ipv6hdr *ip6h;
    //struct tcphdr *tcph;
    //struct udphdr *udph;
    struct icmp6hdr *icmp6;
    //struct arphdr *arph;
};


/**************************\
|  DECAY FACTOR VARIABLES  |
\**************************/

struct decay_factor_t {
    int64_t delta_time_ns;
    uint64_t delta_time_s;
    uint64_t my_shift;
    uint64_t scale_factor_in_logical_shift;
};

/**********************\
|  RESIDUAL VARIABLES  |
\**********************/

struct all_residual_t {
    int32_t ri[LAMBDAS];
    int32_t rj[LAMBDAS];
    int32_t ri_port[LAMBDAS];
    int32_t rj_port[LAMBDAS];
};

/*********************************\
|  DUMPED INFERENTIAL STATISTICS  |
\*********************************/

// Dumped Inferential Statistics for calculating FEATURES
struct dumped_IS_t{

    uint64_t w;         // pkt counter
    uint64_t LS;        // Linear Sum
    uint64_t SS;        // Squared Sum
    uint64_t t_last_ns;    // timestamp in nanoseconds
    uint64_t t_last_s;        // timestamp in seconds
}; //__attribute__((packed));

struct all_dumped_IS_t {

    struct dumped_IS_t dumped_IS[LAMBDAS];
}; //__attribute__((packed));


/*********************\
| FEATURES DEFINITION |
\*********************/

// FEATURES
// ( There are three important attributes: pkt counter, pkt length and timestamp.
//   These features are computated for the pkt length and the delta t of packets. )
struct features_1D_t {
    uint64_t w;
    uint64_t mean;
    uint64_t std_dev;    
};

struct features_2D_t {
    uint64_t magnitude;
    int64_t radius;
    int64_t aprx_cov;
    int64_t corr_coeff;
};

// (3+3+7+7) * #lambdas = 20*5 = 100 features per packet
struct packet_features_t {
    // MI
    struct features_1D_t MI;
    // jitter channel
    struct features_1D_t jitter;
    // socket
    struct features_1D_t socket_1D;
    struct features_2D_t socket_2D;
    // channel
    struct features_1D_t channel_1D;
    struct features_2D_t channel_2D;
};

struct all_packet_features_t {
    // struct of struct
    struct packet_features_t packet_features[LAMBDAS];
};


/*******************\
|   PACKET INFOS    |
\*******************/

#define IP_ADDR_LEN_V4 4   //  4 bytes for IPv4
#define IP_ADDR_LEN_V6 16  // 16 bytes for IPv6

struct ip_addr {
    union {
        uint32_t v4;            // 32-bit IPv4 address
        uint8_t v6[IP_ADDR_LEN_V6];    // 128-bit IPv6 address
    };
};

struct packet_infos_t {
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint16_t eth_proto;
    struct ip_addr src_ip;
    struct ip_addr dst_ip;
    uint16_t ip_proto;
    uint16_t sport;
    uint16_t dport;
    uint8_t  IPType; // 0 -> IPv4, 1 -> IPv6
    uint16_t pkt_len;
    uint64_t timestamp_ns; // the nanoseconds part
    uint64_t timestamp_s; // the seconds part
    uint64_t timestamp; // to collect the timestamp expressed in nanoseconds from eBPF
};


/*******************\
|  KEYS DEFINITION  |
\*******************/

struct key_channel_jitter_t {
    struct ip_addr src_ip;
};

struct key_channel_t {
    struct ip_addr src_ip;
    struct ip_addr dst_ip;
};

struct key_MI_t {
    uint8_t src_mac[6];
    struct ip_addr src_ip;
};

struct key_socket_t {
    struct ip_addr src_ip;
    uint16_t sport;
    struct ip_addr dst_ip;
    uint16_t dport;
};

struct all_key_t {
    struct key_channel_jitter_t k_c_j;
    struct key_channel_t k_c;
    struct key_MI_t k_mi;
    struct key_socket_t k_s;
};

/*******************\
|  SUPPORT STRUCT   |
\*******************/

struct all_key_support_t {
    struct key_channel_t k_support_ip_i;
    struct key_channel_t k_support_ip_j;
    struct key_socket_t k_support_ip_port_i;
    struct key_socket_t k_support_ip_port_j;
};

struct support_dumped_IS_t {
    int64_t SR;        // sum of residuals
    uint64_t t_last_ns;   // in nanoseconds
    uint64_t t_last_s;   // in seconds
};

struct all_support_dumped_IS_t {
    struct support_dumped_IS_t support_dumped_IS[LAMBDAS];
};


struct mean_and_std_dev_t {
    uint64_t mean_i;
    uint64_t mean_j;
    uint64_t std_dev_i;
    uint64_t std_dev_j;
};

/******************\
|  LAMBDA STRUCT   |
\******************/

struct lambda_t {
    uint64_t my_lambda[LAMBDAS];
};

struct performance_t {
    uint64_t counter;
    uint64_t bytes;
    __u32 processor;
    uint64_t total;
};

struct packet_infos_and_features_t {
    struct packet_infos_t my_packet;
    struct all_packet_features_t my_features;
    unsigned long int my_packet_counter;
    __u32 my_packet_processor;
};

#endif // MY_DATATYPE_H