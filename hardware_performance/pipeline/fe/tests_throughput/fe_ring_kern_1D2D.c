/*
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
*/

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "my_datatype.h"
#include "my_ebpf_datatype.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NSEC_PER_SEC 1000000000ULL
#define HALF_NSEC_PER_SEC 500000000ULL
//#define ULONG_MAX 18446744073709551615
//#define ULONG_MAX 0xffffffffffffffff
#define ETH_P_IP        0x0800                /* Internet Protocol packet        */
#define ETH_P_ARP        0x0806                /* Address Resolution packet        */
#define ETH_P_IPV6        0x86DD                /* IPv6 over bluebook                */
#define IPPROTO_ICMPV6 58
#define ITERATIONS 25

struct __attribute__((packed)) arp_hdr {
    __be16 ar_hrd;            /* format of hardware address (HTYPE) */
    __be16 ar_pro;            /* format of protocol address (PTYPE) */
    __u8   ar_hln;            /* length of hardware addr */
    __u8   ar_pln;            /* length of protocol addr */
    __be16 ar_op;             /* ARP opcode (command) */
    __u8   ar_sha[6];  /* sender hardware address (MAC) */
    uint32_t   ar_spa;         /* sender protocol address (IPv4) */
    __u8   ar_tha[6];  /* target hardware address (MAC) */
    uint32_t   ar_tpa;         /* target protocol address (IPv4) */
};

/***********************\
|   SUPPORT FUNCTIONS   |
\***********************/

static unsigned long squareRoot(unsigned long a, unsigned long b, short sign) {

    unsigned long n = 0;

    if (!sign)
        // To avoid a possible underflow 
        n = a < b ? (b - a) : (a - b);
    else
        n = a + b;
        // To avoid possible overflow
        //n = ((a + b) < a || (a + b) < b) ? (ULONG_MAX) : (a + b);

    if (n == 0 || n == 1)
        return n;

    /*
    unsigned long guess = n >> 1;
    unsigned long next_guess = 0;

    // 25 is a good approximation with the range with are taking into account
    for (int i = 0; i < ITERATIONS && guess != 0; i++) {

        next_guess = (guess + (unsigned long) (n / guess)) >> 1;

        if (next_guess >= guess)
            break;

        guess = next_guess; 

        if (guess == 0)
            return 0;
    }
    return guess;
    */
    return n;
}

static __always_inline uint64_t compute_delta_t_s(uint64_t delta_t_s, int64_t delta_t_ns) {

    if (delta_t_ns >= HALF_NSEC_PER_SEC){
        //bpf_trace_printk("delta_t_s: %ld; delta_t_ns: %ld", sizeof("delta_t_s: %ld; delta_t_ns: %ld"), delta_t_s, delta_t_ns);
        return delta_t_s + 1;
    }
    else if (delta_t_ns >= 0 || delta_t_ns >= (int64_t) (-1 * HALF_NSEC_PER_SEC)) {
        return delta_t_s;
    }
    else {
        //bpf_trace_printk("delta_t_s: %ld; delta_t_ns: %ld; returning: %ld", sizeof("delta_t_s: %ld; delta_t_ns: %ld; returning: %ld"), delta_t_s, delta_t_ns, delta_t_s - 1);
        return delta_t_s - 1;
    }
}

// Support function to insert a tuple related to 1D statistics when it is not present
static __always_inline void insert_tuple(struct all_dumped_IS_t my_all_dsi, __u8 map, struct packet_infos_t my_packet, struct all_key_t *my_keys) {

    //JITTER
    if (map == 0) {

        for (int i = 0; i < LAMBDAS; i++){

            my_all_dsi.dumped_IS[i].w = 1;
            my_all_dsi.dumped_IS[i].LS = 0;
            my_all_dsi.dumped_IS[i].SS = 0;
            my_all_dsi.dumped_IS[i].t_last_ns = my_packet.timestamp_ns;
            my_all_dsi.dumped_IS[i].t_last_s = my_packet.timestamp_s;

        }
        bpf_map_update_elem(&channel_jitter_map, &(my_keys->k_c_j), &my_all_dsi, BPF_NOEXIST);
    }
    else {

        for (int i = 0; i < LAMBDAS; i++){

            my_all_dsi.dumped_IS[i].w = 1;
            my_all_dsi.dumped_IS[i].LS = my_packet.pkt_len;
            my_all_dsi.dumped_IS[i].SS = my_packet.pkt_len * my_packet.pkt_len;
            my_all_dsi.dumped_IS[i].t_last_ns = my_packet.timestamp_ns;
            my_all_dsi.dumped_IS[i].t_last_s = my_packet.timestamp_s;

        }

        // MAC-IP
        if (map == 1)
            bpf_map_update_elem(&MI_map, &(my_keys->k_mi), &my_all_dsi, BPF_NOEXIST);
        // CHANNEL
        else if (map == 2)
            bpf_map_update_elem(&channel_map, &(my_keys->k_c), &my_all_dsi, BPF_NOEXIST);
        // SOCKET
        else
            bpf_map_update_elem(&socket_map, &(my_keys->k_s), &my_all_dsi, BPF_NOEXIST);
    }

}

// Support function to update a tuple related to 1D statistics
static __always_inline void update_tuple(struct all_dumped_IS_t * pointer, __u8 map, struct packet_infos_t my_packet, struct decay_factor_t *decay_factor, struct lambda_t *my_lambda_p) {

    uint64_t tmp_delta_time = 0;
    
    // JITTER
    if (map == 0) {

        for (int i = 0; i < LAMBDAS; i++){

            decay_factor->delta_time_ns = my_packet.timestamp_ns - pointer->dumped_IS[i].t_last_ns;
            decay_factor->delta_time_s = my_packet.timestamp_s - pointer->dumped_IS[i].t_last_s;
            tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
            decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
            //bpf_trace_printk("jitter %d, tmp_delta_time: %lu:::%ld", sizeof("jitter %d, tmp_delta_time: %lu:::%ld"), i, tmp_delta_time, tmp_delta_time);
            pointer->dumped_IS[i].w = (pointer->dumped_IS[i].w >> decay_factor->my_shift) + 1;
            pointer->dumped_IS[i].LS = (pointer->dumped_IS[i].LS >> decay_factor->my_shift) + tmp_delta_time;
            pointer->dumped_IS[i].SS = (pointer->dumped_IS[i].SS >> decay_factor->my_shift) + tmp_delta_time * tmp_delta_time;
            pointer->dumped_IS[i].t_last_s = my_packet.timestamp_s;
            pointer->dumped_IS[i].t_last_ns = my_packet.timestamp_ns;

            //if (pointer->dumped_IS[i].LS < tmp_delta_time)
            //    pointer->dumped_IS[i].LS = ULONG_MAX;

            //if (pointer->dumped_IS[i].SS < tmp_delta_time * tmp_delta_time)
            //    pointer->dumped_IS[i].SS = ULONG_MAX;

        }

    }
    else {

        // ALL THE OTHER MAPS
        for (int i = 0; i < LAMBDAS; i++){
            decay_factor->delta_time_ns = my_packet.timestamp_ns - pointer->dumped_IS[i].t_last_ns;
            decay_factor->delta_time_s = my_packet.timestamp_s - pointer->dumped_IS[i].t_last_s;
            tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
            decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
            //bpf_trace_printk("%d, tmp_delta_time: %lu:::%ld", sizeof("%d, tmp_delta_time: %lu:::%ld"), i, tmp_delta_time, tmp_delta_time);
            pointer->dumped_IS[i].w = (pointer->dumped_IS[i].w >> decay_factor->my_shift) + 1;
            pointer->dumped_IS[i].LS = (pointer->dumped_IS[i].LS >> decay_factor->my_shift) + my_packet.pkt_len;
            pointer->dumped_IS[i].SS = (pointer->dumped_IS[i].SS >> decay_factor->my_shift) + my_packet.pkt_len * my_packet.pkt_len;          
            pointer->dumped_IS[i].t_last_s = my_packet.timestamp_s;
            pointer->dumped_IS[i].t_last_ns = my_packet.timestamp_ns;

            //if (pointer->dumped_IS[i].LS < my_packet.pkt_len)
            //    pointer->dumped_IS[i].LS = ULONG_MAX;

            //if (pointer->dumped_IS[i].SS < my_packet.pkt_len * my_packet.pkt_len)
            //    pointer->dumped_IS[i].SS = ULONG_MAX;
        }
    }

}

SEC("xdp")
int xdp_ingress(struct xdp_md *ctx){

    /*******************\
    |   PARSING PHASE   |
    \*******************/

    // The index key for not-overloading-stack arrays
    int key = 0;

    // To store all the pointers which are required to allocate
    struct pointers_t *my_pointers = bpf_map_lookup_elem(&pointers_map, &key);

    if (my_pointers == NULL) {
        bpf_trace_printk("Drop my_pointers map\n", sizeof("Drop my_pointers map\n"), 0);
        return XDP_DROP;
    }

    // Creating the structure for the ring buffer
    // To store the packet info and the features related to it
    struct packet_infos_and_features_t *my_final_package = bpf_map_lookup_elem(&packet_infos_and_features_map, &key);

    if (my_final_package == NULL){
        bpf_trace_printk("Drop my_final_package map\n", sizeof("Drop my_final_package map\n"), 0);
        return XDP_DROP;
    }

    // To store the timestamp
    my_final_package->my_packet.timestamp = bpf_ktime_get_ns();
    //bpf_trace_printk("Timestamp in ns: %lu", sizeof("Timestamp in ns: %lu"), my_final_package->my_packet.timestamp);

    my_final_package->my_packet.timestamp_ns =  my_final_package->my_packet.timestamp % NSEC_PER_SEC;
    my_final_package->my_packet.timestamp_s = my_final_package->my_packet.timestamp / NSEC_PER_SEC;
    //bpf_trace_printk("s: %lu; ns: %lu", sizeof("s: %lu; ns: %lu"), my_final_package->my_packet.timestamp_s, my_final_package->my_packet.timestamp_ns);
    // To point at the beginning and the end of the packet
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    my_final_package->my_packet.pkt_len = data_end - data;

    // To store packet counter and the amount of bytes collected
    struct performance_t *packet_number = bpf_map_lookup_elem(&packet_number_map, &key);

    if (packet_number == NULL){
        bpf_trace_printk("Drop packet_number map", sizeof("Drop packet_number map"));
        return XDP_DROP;
    }

    packet_number->total++;
    //bpf_trace_printk("Total: %u", sizeof("Total: %u"), packet_number->total);

    // Ethernet layer
    my_pointers->eth = data;

    // Check if the ethernet layer is misformatted
    // it's like (my_pointers->eth + sizeof(struct ethhdr))
    // (void *) to avoid annoying warning with the compiler due to
    // data_end has to be void * because at the beginning
    // it's not possible to anticipate the exact size of the pkt
    // and as consequence, the pkt type
    if ((void *)(my_pointers->eth + 1) > data_end){
        bpf_trace_printk("ETH malformattato %d\n", sizeof("ETH malformattato\n"), 0);
        return XDP_DROP;
    }

    // Pointer used to reduce the pointers on the stack
    // because the calls like "my_pointers->eth->h_source" are not working well
    void * multipurpose_pointer = my_pointers->eth;

    if (multipurpose_pointer == NULL){
        bpf_trace_printk("Drop multipurpose_pointer map\n", sizeof("Drop multipurpose_pointer map\n"), 0);
        return XDP_DROP;
    }

    my_final_package->my_packet.eth_proto = bpf_htons(((struct ethhdr *) multipurpose_pointer)->h_proto);

    // Storing MACs
    __builtin_memcpy(my_final_package->my_packet.src_mac, ((struct ethhdr *) multipurpose_pointer)->h_source, 6);
    __builtin_memcpy(my_final_package->my_packet.dst_mac, ((struct ethhdr *) multipurpose_pointer)->h_dest, 6);
    
    if (my_final_package->my_packet.eth_proto == ETH_P_ARP) {  // case: ARP
        
        struct arp_hdr *arph = (struct arp_hdr *) (data + sizeof(struct ethhdr));
    
        if ((void *)(arph + 1) > data_end){
            bpf_trace_printk("ARP malformattato\n", sizeof("ARP malformattato\n"), 0);
            return XDP_DROP;
        }

        my_final_package->my_packet.IPType = 0;
        my_final_package->my_packet.sport = 2;
        my_final_package->my_packet.dport = 2;
        my_final_package->my_packet.src_ip.v4 = arph->ar_spa;
        my_final_package->my_packet.dst_ip.v4 = arph->ar_tpa;
    }
    else if (my_final_package->my_packet.eth_proto == ETH_P_IP){ // case: IPv4
        
        my_pointers->iph = data + sizeof(struct ethhdr);

        if ((void *)(my_pointers->iph + 1) > data_end){
            bpf_trace_printk("IP malformattato\n", sizeof("IP malformattato\n"), 0);
            return XDP_DROP;
        }
        multipurpose_pointer = my_pointers->iph;
        my_final_package->my_packet.src_ip.v4 = ((struct iphdr *) multipurpose_pointer)->saddr;
        my_final_package->my_packet.dst_ip.v4 = ((struct iphdr *) multipurpose_pointer)->daddr;
        my_final_package->my_packet.IPType = 0;
        //my_final_package->my_packet.pkt_len = bpf_ntohs(((struct iphdr *) multipurpose_pointer)->tot_len);
        my_final_package->my_packet.ip_proto = ((struct iphdr *) multipurpose_pointer)->protocol;

        if (my_final_package->my_packet.ip_proto == IPPROTO_ICMP) { // case: ICMP

            my_final_package->my_packet.sport = 3;
            my_final_package->my_packet.dport = 3;

        } else if (my_final_package->my_packet.ip_proto == IPPROTO_TCP) { // Packet is TCP
            
            my_pointers->tcph = (struct tcphdr *) (data + sizeof(struct ethhdr) + sizeof(struct iphdr));
            multipurpose_pointer = (struct tcphdr *) my_pointers->tcph;

            if ((void *)(my_pointers->tcph + 1) > data_end) {
                bpf_trace_printk("TCP v4 malformattato %d\n", sizeof("TCP v4 malformattato\n"), 0);
                return XDP_DROP;
            }

            my_final_package->my_packet.sport = bpf_ntohs(my_pointers->tcph->source);
            my_final_package->my_packet.dport = bpf_ntohs(((struct tcphdr *) multipurpose_pointer)->dest);
            
        } else if (my_final_package->my_packet.ip_proto == IPPROTO_UDP) { // Packet is UDP
            
            my_pointers->udph = (struct udphdr *) (data + sizeof(struct ethhdr) + sizeof(struct iphdr));
            multipurpose_pointer = (struct udphdr *) my_pointers->udph;

            if ((void *)(my_pointers->udph + 1) > data_end) {
                bpf_trace_printk("UDP v4 malformattato %d\n", sizeof("UDP v4 malformattato\n"), 0);
                return XDP_DROP;
            }

            my_final_package->my_packet.sport = bpf_ntohs(((struct udphdr *) multipurpose_pointer)->source);
            my_final_package->my_packet.dport = bpf_ntohs(((struct udphdr *) multipurpose_pointer)->dest);

        } else {
            //bpf_trace_printk("IPv4 packet with unhandled protocol: %u\n", sizeof("IPv4 packet with unhandled protocol: %u\n"),my_final_package->my_packet.ip_proto);
            //return XDP_PASS;
            my_final_package->my_packet.sport = 20;
            my_final_package->my_packet.dport = 20;
        }

    } else if (my_final_package->my_packet.eth_proto == ETH_P_IPV6) {  // case: IPv6
        
        my_pointers->ip6h = data + sizeof(struct ethhdr);
        multipurpose_pointer = my_pointers->ip6h;

        if ((void *)(my_pointers->ip6h + 1) > data_end) {
            bpf_trace_printk("IP v6 malformattato %d\n", sizeof("IP v6 malformattato\n"), 0);
            return XDP_DROP;
        }

        __builtin_memcpy(my_final_package->my_packet.src_ip.v6, ((struct ipv6hdr *) multipurpose_pointer)->saddr.in6_u.u6_addr8, 16);
        __builtin_memcpy(my_final_package->my_packet.dst_ip.v6, ((struct ipv6hdr *) multipurpose_pointer)->daddr.in6_u.u6_addr8, 16);
        //__builtin_memcpy(my_packet.dst_ip.v6, ip6h->daddr.in6_u, 16);
        my_final_package->my_packet.IPType = 1;
        
        // Checking the next header field to identify the transport layer protocol
        my_final_package->my_packet.ip_proto = ((struct ipv6hdr *) multipurpose_pointer)->nexthdr;

        if (my_final_package->my_packet.ip_proto == IPPROTO_TCP) {

            my_pointers->tcph = (struct tcphdr *)(data + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
            multipurpose_pointer = my_pointers->tcph;

            if ((void *)(my_pointers->tcph + 1) > data_end) {
                bpf_trace_printk("TCP v6 malformattato %d\n", sizeof("TCP v6 malformattato\n"), 0);
                return XDP_DROP;
            }

            my_final_package->my_packet.sport = bpf_ntohs(((struct tcphdr *) multipurpose_pointer)->source);
            my_final_package->my_packet.dport = bpf_ntohs(((struct tcphdr *) multipurpose_pointer)->dest);
            //my_final_package->my_packet.sport = bpf_ntohs(tcph->source);
            //my_final_package->my_packet.dport = bpf_ntohs(tcph->dest);

        } else if (my_final_package->my_packet.ip_proto == IPPROTO_UDP) {

            my_pointers->udph = (struct udphdr *)(data + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
            multipurpose_pointer = my_pointers->udph;

            if ((void *)(my_pointers->udph + 1) > data_end) {
                bpf_trace_printk("UDP v6 malformattato %d\n", sizeof("UDP v6 malformattato\n"), 0);
                return XDP_DROP;
            }

            my_final_package->my_packet.sport = bpf_ntohs(((struct udphdr *) multipurpose_pointer)->source);
            my_final_package->my_packet.dport = bpf_ntohs(((struct udphdr *) multipurpose_pointer)->dest);

        } else if (my_final_package->my_packet.ip_proto == IPPROTO_ICMPV6) {

            my_final_package->my_packet.sport = 4;
            my_final_package->my_packet.dport = 4;
           
        } else {
            //bpf_trace_printk("IPv6 packet with unhandled protocol: %d\n", sizeof("IPv6 packet with unhandled protocol: %d\n"), my_final_package->my_packet.ip_proto);
            //return XDP_PASS;     // we don't care about it
            my_final_package->my_packet.sport = 30;
            my_final_package->my_packet.dport = 30;
            my_final_package->my_packet.IPType = 0;
            my_final_package->my_packet.src_ip.v4 = 30;
            my_final_package->my_packet.dst_ip.v4 = 30;
        }

        //*/
        //bpf_trace_printk("Packet with unhandled protocol (IPv6): %u\n", sizeof("Packet with unhandled protocol (IPv6): %u\n"), my_final_package->my_packet.eth_proto);
        

    } else if (my_final_package->my_packet.eth_proto == 0x172) {

        bpf_trace_printk("Packet with CDP", sizeof("Packet with CDP"));

        my_final_package->my_packet.ip_proto = 0x172;
        my_final_package->my_packet.sport = 50;
        my_final_package->my_packet.dport = 50;
        my_final_package->my_packet.IPType = 0;
        my_final_package->my_packet.src_ip.v4 = 50;
        my_final_package->my_packet.dst_ip.v4 = 50;

    } else {

        //bpf_trace_printk("Packet with unhandled protocol: %u\n", sizeof("Packet with unhandled protocol: %u\n"), my_final_package->my_packet.eth_proto);
        //bpf_trace_printk("Source MAC: %02x:%02x:%02x:", sizeof("Source MAC: %02x:%02x:%02x:"), my_final_package->my_packet.src_mac[0], my_final_package->my_packet.src_mac[1], my_final_package->my_packet.src_mac[2]);
        //bpf_trace_printk("Source MAC: %02x:%02x:%02x\n", sizeof("Source MAC: %02x:%02x:%02x\n"), my_final_package->my_packet.src_mac[3], my_final_package->my_packet.src_mac[4], my_final_package->my_packet.src_mac[5]);
        //bpf_trace_printk("Destination MAC: %02x:%02x:%02x:", sizeof("Destination MAC: %02x:%02x:%02x:"), my_final_package->my_packet.dst_mac[0], my_final_package->my_packet.dst_mac[1], my_final_package->my_packet.dst_mac[2]);
        //bpf_trace_printk("Destination MAC: %02x:%02x:%02x\n", sizeof("Destination MAC: %02x:%02x:%02x\n"), my_final_package->my_packet.dst_mac[3], my_final_package->my_packet.dst_mac[4], my_final_package->my_packet.dst_mac[5]);
        
        
        my_final_package->my_packet.sport = 0;
        my_final_package->my_packet.dport = 0;
        my_final_package->my_packet.ip_proto = my_final_package->my_packet.eth_proto;
        my_final_package->my_packet.IPType = 0;
        my_final_package->my_packet.src_ip.v4 = 0;
        my_final_package->my_packet.dst_ip.v4 = 0;

    }

    
    packet_number->processor = bpf_get_smp_processor_id();

    // First packet
    if (packet_number->counter == 0) {

        packet_number->counter = 1;
        packet_number->bytes = my_final_package->my_packet.pkt_len;
    }
    else {

        packet_number->counter++;
        packet_number->bytes += my_final_package->my_packet.pkt_len;
    }
    //bpf_trace_printk("Pkt#: %ld parsed!", sizeof("Pkt#: %ld parsed!"), packet_number->counter);

    /*
    bpf_trace_printk("PACKET RECEIVED! at time %ld", my_packet->timestamp);
    bpf_trace_printk("srcMac %x | dstMac %x | eth proto %x", my_packet->src_mac, my_packet->dst_mac, bpf_htons(my_packet->eth_proto)),
    bpf_trace_printk("srcIP %x | dstIP %d", my_packet->src_ip.v4, my_packet->dst_ip.v4);
    bpf_trace_printk("protocol %x | tot_len %d", my_packet->ip_proto, my_packet->pkt_len);
    bpf_trace_printk("sport: %d | dport: %d | IPType: %d", my_packet->sport, my_packet->dport, my_packet->IPType);
    bpf_trace_printk("----------------");
    bpf_trace_printk("Source MAC: %02x:%02x:%02x:", my_packet->src_mac[0], my_packet->src_mac[1], my_packet->src_mac[2]);
    bpf_trace_printk("Source MAC: %02x:%02x:%02x\n", my_packet->src_mac[3], my_packet->src_mac[4], my_packet->src_mac[5]);
    */

    //bpf_trace_printk("Pacchetto OK\n");

    /****************\
    |   KEYS PHASE   |
    \****************/

    // SETTING THE KEYS FOR ALL MAPS
    struct all_key_t *my_keys = bpf_map_lookup_elem(&keys_map, &key);

    if (my_keys == NULL) {
        bpf_trace_printk("Drop keys map", sizeof("Drop keys map"));
        return XDP_DROP;
    }

    // Channel jitter key

    if (my_final_package->my_packet.IPType == 0) {
        my_keys->k_c_j.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
    } else {
        __builtin_memcpy(my_keys->k_c_j.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
    }

    // Channel key

    if (my_final_package->my_packet.IPType == 0) {
        my_keys->k_c.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
        my_keys->k_c.dst_ip.v4 = my_final_package->my_packet.dst_ip.v4;
    } else {
        __builtin_memcpy(my_keys->k_c.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
        __builtin_memcpy(my_keys->k_c.dst_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
    }

    // MAC-IP key

    __builtin_memcpy(my_keys->k_mi.src_mac, my_final_package->my_packet.src_mac, 6);

    if (my_final_package->my_packet.IPType == 0) {
        my_keys->k_mi.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
    } else {
        __builtin_memcpy(my_keys->k_mi.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
    }
    
    // Socket key

    // 1 "linux" byte due to there is no support for 1 bit
    __u8 yes_socket = 1;

    if (my_final_package->my_packet.IPType == 0) {
        my_keys->k_s.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
        my_keys->k_s.dst_ip.v4 = my_final_package->my_packet.dst_ip.v4;
    } else {
        __builtin_memcpy(my_keys->k_s.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
        __builtin_memcpy(my_keys->k_s.dst_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
    }

    if ((my_final_package->my_packet.sport >= 1 && my_final_package->my_packet.dport >= 1)
    ) {
        my_keys->k_s.sport = my_final_package->my_packet.sport;
        my_keys->k_s.dport = my_final_package->my_packet.dport;
    } else {
        // NO SOCKET
        yes_socket = 0;
    }

    //bpf_trace_printk("Pkt#: %ld keys!", sizeof("Pkt#: %ld keys!"), packet_number->counter);

    // Support keys
    struct all_key_support_t *my_support_keys = bpf_map_lookup_elem(&keys_support_map, &key);

    if (my_support_keys == NULL) {
        return XDP_DROP;
    }

    // IP map
    if (my_final_package->my_packet.IPType == 0) {
        my_support_keys->k_support_ip_i.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
        my_support_keys->k_support_ip_i.dst_ip.v4 = my_final_package->my_packet.dst_ip.v4;
        my_support_keys->k_support_ip_j.src_ip.v4 = my_final_package->my_packet.dst_ip.v4;
        my_support_keys->k_support_ip_j.dst_ip.v4 = my_final_package->my_packet.src_ip.v4;
    } else {
        __builtin_memcpy(my_support_keys->k_support_ip_i.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
        __builtin_memcpy(my_support_keys->k_support_ip_i.dst_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
        __builtin_memcpy(my_support_keys->k_support_ip_j.src_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
        __builtin_memcpy(my_support_keys->k_support_ip_j.dst_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
    }

    // IP port map
    if (yes_socket) {

        if (my_final_package->my_packet.IPType == 0) {
            my_support_keys->k_support_ip_port_i.src_ip.v4 = my_final_package->my_packet.src_ip.v4;
            my_support_keys->k_support_ip_port_i.dst_ip.v4 = my_final_package->my_packet.dst_ip.v4;
            my_support_keys->k_support_ip_port_j.src_ip.v4 = my_final_package->my_packet.dst_ip.v4;
            my_support_keys->k_support_ip_port_j.dst_ip.v4 = my_final_package->my_packet.src_ip.v4;
        } else {
            __builtin_memcpy(my_support_keys->k_support_ip_port_i.src_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
            __builtin_memcpy(my_support_keys->k_support_ip_port_i.dst_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
            __builtin_memcpy(my_support_keys->k_support_ip_port_j.src_ip.v6, my_final_package->my_packet.dst_ip.v6, 16);
            __builtin_memcpy(my_support_keys->k_support_ip_port_j.dst_ip.v6, my_final_package->my_packet.src_ip.v6, 16);
        }

        my_support_keys->k_support_ip_port_i.sport = my_final_package->my_packet.sport;
        my_support_keys->k_support_ip_port_i.dport = my_final_package->my_packet.dport;
        my_support_keys->k_support_ip_port_j.sport = my_final_package->my_packet.dport;
        my_support_keys->k_support_ip_port_j.dport = my_final_package->my_packet.sport;

    }
    
    //bpf_trace_printk("Chiavi ok\n");

    /*****************************************\
    |   DUMPED INCREMENTAL STATISTICS PHASE   |
    \*****************************************/

    // To store lambda parameters
    struct lambda_t *my_lambda_p = bpf_map_lookup_elem(&lambda_map, &key);
    
    if (my_lambda_p == NULL) {
        bpf_trace_printk("Drop lambda map", sizeof("Drop lambda map"));
        return XDP_DROP;
    }

    // Everything is multiplied by 128 due to the not presence of floating point
    //  5    3   1   0.1   0.01
    //  640  384 128 12    1
    // corresponding to a 7 binary shifts
    my_lambda_p->my_lambda[0] = 1;
    my_lambda_p->my_lambda[1] = 12;
    my_lambda_p->my_lambda[2] = 128;
    my_lambda_p->my_lambda[3] = 384;
    my_lambda_p->my_lambda[4] = 640;

    // To store all the variables linked to the decay factor
    struct decay_factor_t* decay_factor = bpf_map_lookup_elem(&decay_factor_map, &key);

    if (decay_factor == NULL) {
        bpf_trace_printk("Drop decay factor map", sizeof("Drop decay factor map"));
        return XDP_DROP;
    }

    decay_factor->delta_time_ns = 0;
    decay_factor->delta_time_s = 0;
    decay_factor->my_shift = 0;
    decay_factor->scale_factor_in_logical_shift = 7;

    struct all_dumped_IS_t my_all_dsi = {0};


      // -------------------------------------------------------------------- \\
     // ------------------------- CHANNEL JITTER MAP ------------------------- \\
    // ------------------------------------------------------------------------ \\

    struct all_dumped_IS_t *channel_jitter_dsi_fd = bpf_map_lookup_elem(&channel_jitter_map, &(my_keys->k_c_j));

    if (channel_jitter_dsi_fd == NULL) {

        insert_tuple(my_all_dsi, 0, my_final_package->my_packet, my_keys);
    }
    else {
        
        update_tuple(channel_jitter_dsi_fd, 0, my_final_package->my_packet, decay_factor, my_lambda_p);
    }

      // -------------------------------------------------------------------- \\
     // ----------------------------- MAC-IP MAP ----------------------------- \\
    // ------------------------------------------------------------------------ \\

    struct all_dumped_IS_t *mi_dsi_fd = bpf_map_lookup_elem(&MI_map, &(my_keys->k_mi));

    if (mi_dsi_fd == NULL) {

        insert_tuple(my_all_dsi, 1, my_final_package->my_packet, my_keys);

    }
    else {
        
        update_tuple(mi_dsi_fd, 1, my_final_package->my_packet, decay_factor, my_lambda_p);
    }

      // --------------------------------------------------------------------- \\
     // ----------------------------- CHANNEL MAP ----------------------------- \\
    // ------------------------------------------------------------------------- \\

    struct all_dumped_IS_t *channel_dsi_fd = bpf_map_lookup_elem(&channel_map, &(my_keys->k_c));

    if (channel_dsi_fd == NULL) {

        insert_tuple(my_all_dsi, 2, my_final_package->my_packet, my_keys);
        
    } else {

        update_tuple(channel_dsi_fd, 2, my_final_package->my_packet, decay_factor, my_lambda_p);

    }
    channel_dsi_fd = bpf_map_lookup_elem(&channel_map, &(my_keys->k_c));

    //if (channel_dsi_fd != NULL) {
    //    bpf_trace_printk("insertion channel i: %d", sizeof("insertion channel i: %d"), packet_number->counter);
    //    bpf_trace_printk("insertion channel w: %d", sizeof("insertion channel w: %d"), channel_dsi_fd->dumped_IS[0].w);
    //    bpf_trace_printk("insertion channel ls: %d", sizeof("insertion channel ls: %d"), channel_dsi_fd->dumped_IS[0].LS);
    //    bpf_trace_printk("insertion channel ss: %d", sizeof("insertion channel ss: %d"), channel_dsi_fd->dumped_IS[0].SS);
    //}
    

      // ------------------------------------------------------------------- \\
     // ----------------------------- SOCKET MAP ---------------------------- \\
    // ----------------------------------------------------------------------- \\

    if (yes_socket) {

        struct all_dumped_IS_t *socket_dsi_fd = bpf_map_lookup_elem(&socket_map, &(my_keys->k_s));

        if (socket_dsi_fd == NULL) {

            insert_tuple(my_all_dsi, 3, my_final_package->my_packet, my_keys);
        }
        else {
            
            update_tuple(socket_dsi_fd, 3, my_final_package->my_packet, decay_factor, my_lambda_p);
        }

    }

    //bpf_trace_printk("Pkt#: %ld maps!", sizeof("Pkt#: %ld maps!"), packet_number->counter);

      // --------------------------------------------------------------------- \\
     // ---------------- RESIDUAL COMPUTATION for CHANNEL MAP ----------------- \\
    // ------------------------------------------------------------------------- \\

    struct all_residual_t *residual = bpf_map_lookup_elem(&residuals_map, &key);

    if (residual == NULL)
        return XDP_DROP;

    // Computing the residuals for both directions

    struct all_dumped_IS_t *i_fd = bpf_map_lookup_elem(&channel_map, &(my_support_keys->k_support_ip_i));

    if (i_fd != NULL) {

        for (int i = 0; i < LAMBDAS; i++)
            residual->ri[i] = my_final_package->my_packet.pkt_len - (int)(i_fd->dumped_IS[i].LS / i_fd->dumped_IS[i].w);

    } else {
        // useless because this is for i which was updated before
        for (int i = 0; i < LAMBDAS; i++)
            residual->ri[i] = 0;
    }

    struct all_dumped_IS_t *j_fd = bpf_map_lookup_elem(&channel_map, &(my_support_keys->k_support_ip_j));

    if (j_fd != NULL) {

        for (int i = 0; i < LAMBDAS; i++)
            residual->rj[i] = my_final_package->my_packet.pkt_len - (int)(j_fd->dumped_IS[i].LS / j_fd->dumped_IS[i].w);

    } else {
        for (int i = 0; i < LAMBDAS; i++)
            residual->rj[i] = 0;
    }

    /*
    bpf_trace_printk("Residuals 0, %ld, %ld", residual->ri[0], residual->rj[0]);
    bpf_trace_printk("Residuals 1, %ld, %ld", residual->ri[1], residual->rj[1]);
    bpf_trace_printk("Residuals 2, %ld, %ld", residual->ri[2], residual->rj[2]);
    bpf_trace_printk("Residuals 3, %ld, %ld", residual->ri[3], residual->rj[3]);
    bpf_trace_printk("Residuals 4, %ld, %ld", residual->ri[4], residual->rj[4]);
    */

    // Storing the SR after checking if a previous initialization was done

    struct all_support_dumped_IS_t *supp_dsi = bpf_map_lookup_elem(&supp_dsi_map, &key);

    struct all_support_dumped_IS_t *IP_map_fd_i = bpf_map_lookup_elem(&IP_map, &(my_support_keys->k_support_ip_i));
    struct all_support_dumped_IS_t *IP_map_fd_j = bpf_map_lookup_elem(&IP_map, &(my_support_keys->k_support_ip_j));

    __u8 miss_i = (IP_map_fd_i == NULL);
    
    if (supp_dsi == NULL)
        return XDP_DROP;

    __u8 miss_j = (IP_map_fd_j == NULL);

    uint64_t tmp_delta_time = 0;
    int64_t SR_channel[LAMBDAS] = {0};
    int64_t SR_socket[LAMBDAS] = {0};

    // if there is no initialization for this stream
    if (miss_i) {

        if (miss_j) {
            // if there is no tuple even for the reverse stream in our support table
            // the tuple will be inserted for the 'i' stream
            for (int i = 0; i < LAMBDAS; i++) {

                supp_dsi->support_dumped_IS[i].SR = (residual->ri[i]) * (residual->rj[i]);
                supp_dsi->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
                supp_dsi->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
                SR_channel[i] = supp_dsi->support_dumped_IS[i].SR;
            }
            bpf_map_update_elem(&IP_map, &(my_support_keys->k_support_ip_i), supp_dsi, BPF_NOEXIST);
        }
        else {
            // it was already initialized but in the opposite way
            // it has to be just updated
            for (int i = 0; i < LAMBDAS; i++) {
                decay_factor->delta_time_ns = my_final_package->my_packet.timestamp_ns - IP_map_fd_j->support_dumped_IS[i].t_last_ns;
                decay_factor->delta_time_s = my_final_package->my_packet.timestamp_s - IP_map_fd_j->support_dumped_IS[i].t_last_s;
                tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
                decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
                
                IP_map_fd_j->support_dumped_IS[i].SR = (IP_map_fd_j->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri[i]) * (residual->rj[i]);
                IP_map_fd_j->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
                IP_map_fd_j->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
                SR_channel[i] = IP_map_fd_j->support_dumped_IS[i].SR;
            }
        }
    

    } else {
        // the stream i has already a tuple
        // and it has to be just updated
        for (int i = 0; i < LAMBDAS; i++) {
            decay_factor->delta_time_ns = my_final_package->my_packet.timestamp_ns - IP_map_fd_i->support_dumped_IS[i].t_last_ns;
            decay_factor->delta_time_s = my_final_package->my_packet.timestamp_s - IP_map_fd_i->support_dumped_IS[i].t_last_s;
            tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
            decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
            
            IP_map_fd_i->support_dumped_IS[i].SR = (IP_map_fd_i->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri[i]) * (residual->rj[i]);
            IP_map_fd_i->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
            IP_map_fd_i->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
            SR_channel[i] = IP_map_fd_i->support_dumped_IS[i].SR;

        }

    }

      // --------------------------------------------------------------------- \\
     // ----------------- RESIDUAL COMPUTATION for SOCKET MAP ----------------- \\
    // ------------------------------------------------------------------------- \\

    if (yes_socket) {

        struct all_dumped_IS_t *i_port_fd = bpf_map_lookup_elem(&socket_map, &(my_support_keys->k_support_ip_port_i));

        if (i_port_fd != NULL) {

            for (int i = 0; i < LAMBDAS; i++)
                residual->ri_port[i] = my_final_package->my_packet.pkt_len - (int)(i_port_fd->dumped_IS[i].LS / i_port_fd->dumped_IS[i].w);

        } else {
            // useless because this is for i which was updated before
            for (int i = 0; i < LAMBDAS; i++)
                residual->ri_port[i] = 0;
        }

        struct all_dumped_IS_t *j_port_fd = bpf_map_lookup_elem(&socket_map, &(my_support_keys->k_support_ip_port_j));

        if (j_port_fd != NULL) {

            for (int i = 0; i < LAMBDAS; i++)
                residual->rj_port[i] = my_final_package->my_packet.pkt_len - (int)(j_port_fd->dumped_IS[i].LS / j_port_fd->dumped_IS[i].w);

        } else {
            for (int i = 0; i < LAMBDAS; i++)
                residual->rj_port[i] = 0;
        }

        // here the supp_dsi is used again to not overload the memory of stack

        struct all_support_dumped_IS_t *IPport_map_fd_i = bpf_map_lookup_elem(&IPport_map, &(my_support_keys->k_support_ip_port_i));
        struct all_support_dumped_IS_t *IPport_map_fd_j = bpf_map_lookup_elem(&IPport_map, &(my_support_keys->k_support_ip_port_j));
        
/*
        // if there is no initialization for this stream
        if (IPport_map_fd_i == NULL) {

            if (IPport_map_fd_j == NULL) {
                // if there is no tuple even for the reverse stream in our support table, the i stream will be set
                for (int i = 0; i != NULL && i < LAMBDAS; i++) {

                    supp_dsi->support_dumped_IS[i].SR = (residual->ri_port[i]) * (residual->rj_port[i]);
                    supp_dsi->support_dumped_IS[i].t_last = my_final_package->my_packet.timestamp;

                }

                bpf_map_update_elem(&IPport_map, &(my_support_keys->k_support_ip_port_i), supp_dsi, BPF_NOEXIST);
            }
            else {
                // it was already initialized but in the opposite way and it has to be updated
                for (int i = 0; i != NULL && i < LAMBDAS; i++) {

                    IPport_map_fd_j->support_dumped_IS[i].SR = (IPport_map_fd_j->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri_port[i]) * (residual->rj_port[i]);
                    IPport_map_fd_j->support_dumped_IS[i].t_last = my_final_package->my_packet.timestamp;

                }
            }

        } else {
            // the stream i has already a tuple and it has to be updated
            for (int i = 0; i != NULL && i < LAMBDAS; i++) {

                IPport_map_fd_i->support_dumped_IS[i].SR = (IPport_map_fd_i->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri_port[i]) * (residual->rj_port[i]);
                IPport_map_fd_i->support_dumped_IS[i].t_last = my_final_package->my_packet.timestamp;

            }

        }
*/
        if (IPport_map_fd_i != NULL) {
            // the stream i has already a tuple and it has to be updated
            for (int i = 0; i < LAMBDAS; i++) {
                decay_factor->delta_time_ns = my_final_package->my_packet.timestamp_ns - IPport_map_fd_i->support_dumped_IS[i].t_last_ns;
                decay_factor->delta_time_s = my_final_package->my_packet.timestamp_s - IPport_map_fd_i->support_dumped_IS[i].t_last_s;
                tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
                decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
                
                IPport_map_fd_i->support_dumped_IS[i].SR = (IPport_map_fd_i->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri_port[i]) * (residual->rj_port[i]);
                IPport_map_fd_i->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
                IPport_map_fd_i->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
                SR_socket[i] = IPport_map_fd_i->support_dumped_IS[i].SR;
            }
        }
        else {

            if (IPport_map_fd_j != NULL) {
                // it was already initialized but in the opposite way and it has to be updated
                for (int i = 0; i < LAMBDAS; i++) {
                    decay_factor->delta_time_ns = my_final_package->my_packet.timestamp_ns - IPport_map_fd_j->support_dumped_IS[i].t_last_ns;
                    decay_factor->delta_time_s = my_final_package->my_packet.timestamp_s - IPport_map_fd_j->support_dumped_IS[i].t_last_s;
                    tmp_delta_time = compute_delta_t_s(decay_factor->delta_time_s, decay_factor->delta_time_ns);
                    decay_factor->my_shift = (my_lambda_p->my_lambda[i] * tmp_delta_time) >> decay_factor->scale_factor_in_logical_shift;
                    
                    IPport_map_fd_j->support_dumped_IS[i].SR = (IPport_map_fd_j->support_dumped_IS[i].SR >> decay_factor->my_shift) + (residual->ri_port[i]) * (residual->rj_port[i]);
                    IPport_map_fd_j->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
                    IPport_map_fd_j->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
                    SR_socket[i] = IPport_map_fd_j->support_dumped_IS[i].SR;
                }

            }
            else {
                // if there is no tuple even for the reverse stream in our support table, the i stream will be set
                for (int i = 0; i < LAMBDAS; i++) {

                    supp_dsi->support_dumped_IS[i].SR = (residual->ri_port[i]) * (residual->rj_port[i]);
                    supp_dsi->support_dumped_IS[i].t_last_s = my_final_package->my_packet.timestamp_s;
                    supp_dsi->support_dumped_IS[i].t_last_ns = my_final_package->my_packet.timestamp_ns;
                    SR_socket[i] = supp_dsi->support_dumped_IS[i].SR;
                }

                bpf_map_update_elem(&IPport_map, &(my_support_keys->k_support_ip_port_i), supp_dsi, BPF_NOEXIST);

            }
        }
    }

    //bpf_trace_printk("DUMPED phase OK\n");

    /*********************\
    |    FEATURE PHASE    |
    \*********************/

    // To avoid to calculate mean and std_dev everytime
    struct mean_and_std_dev_t * my_mean_and_std_dev = bpf_map_lookup_elem(&mean_and_std_dev_map, &key);

    if (my_mean_and_std_dev == NULL)
        return XDP_DROP;

    my_mean_and_std_dev->mean_j = 0;
    my_mean_and_std_dev->mean_i = 0;
    my_mean_and_std_dev->std_dev_i = 0;
    my_mean_and_std_dev->std_dev_j = 0;

    if (my_final_package == NULL) {
        bpf_trace_printk("Drop my_final_package map", sizeof("Drop my_final_package map"));
        return XDP_DROP;
    }

    unsigned long int a = 0;
    unsigned long int b = 0;


      // --------------------------------------------------------------------- \\
     // ----------------- FEATURES COMPUTATION for MAC-IP MAP ----------------- \\
    // ------------------------------------------------------------------------- \\

    mi_dsi_fd = bpf_map_lookup_elem(&MI_map, &(my_keys->k_mi));

    if (mi_dsi_fd == NULL) {
        bpf_trace_printk("Drop MI map", sizeof("Drop MI map"));
        return XDP_DROP;
    }

    for (int i = 0; i < LAMBDAS; i++) {

        my_final_package->my_features.packet_features[i].MI.w = mi_dsi_fd->dumped_IS[i].w;
        my_final_package->my_features.packet_features[i].MI.mean = mi_dsi_fd->dumped_IS[i].LS / mi_dsi_fd->dumped_IS[i].w;

        a = mi_dsi_fd->dumped_IS[i].SS / mi_dsi_fd->dumped_IS[i].w;
        b = my_final_package->my_features.packet_features[i].MI.mean * my_final_package->my_features.packet_features[i].MI.mean;
        my_final_package->my_features.packet_features[i].MI.std_dev = a < b ? (b - a) : (a - b);
    }

    //bpf_trace_printk("Pkt#: %ld MAC-IP featured", sizeof("Pkt#: %ld MAC-IP featured"), packet_number->counter);

      // --------------------------------------------------------------------- \\
     // ------------- FEATURES COMPUTATION for CHANNEL JITTER MAP ------------- \\
    // ------------------------------------------------------------------------- \\

    channel_jitter_dsi_fd = bpf_map_lookup_elem(&channel_jitter_map, &(my_keys->k_c_j));

    if (channel_jitter_dsi_fd == NULL) {
        bpf_trace_printk("Drop channel jitter map", sizeof("Drop channel jitter map"));
        return XDP_DROP;
    }
    
    for (int i = 0; i < LAMBDAS; i++) {
        my_final_package->my_features.packet_features[i].jitter.w = channel_jitter_dsi_fd->dumped_IS[i].w;
        my_final_package->my_features.packet_features[i].jitter.mean = channel_jitter_dsi_fd->dumped_IS[i].LS / channel_jitter_dsi_fd->dumped_IS[i].w;
        
        a = channel_jitter_dsi_fd->dumped_IS[i].SS / channel_jitter_dsi_fd->dumped_IS[i].w;
        b = my_final_package->my_features.packet_features[i].jitter.mean * my_final_package->my_features.packet_features[i].jitter.mean;
        my_final_package->my_features.packet_features[i].jitter.std_dev = a < b ? (b - a) : (a - b);
        
    }

    //bpf_trace_printk("Feature computation JITTER ok\n");

      // --------------------------------------------------------------------- \\
     // ----------------- FEATURES COMPUTATION for SOCKET MAP ----------------- \\
    // ------------------------------------------------------------------------- \\

    if (yes_socket) {

        struct all_dumped_IS_t *socket_dsi_fd = bpf_map_lookup_elem(&socket_map, &(my_keys->k_s));
        struct all_dumped_IS_t *socket_stream_j = bpf_map_lookup_elem(&socket_map, &(my_support_keys->k_support_ip_port_j));
        __u8 no_stream_j = 0;

        struct all_support_dumped_IS_t *IPport_map_fd_i = bpf_map_lookup_elem(&IPport_map, &(my_support_keys->k_support_ip_port_i));
        struct all_support_dumped_IS_t *IPport_map_fd_j = bpf_map_lookup_elem(&IPport_map, &(my_support_keys->k_support_ip_port_j));

        if (socket_stream_j == NULL)
            no_stream_j = 1;

        if (socket_dsi_fd == NULL) {
            bpf_trace_printk("Drop socket map", sizeof("Drop socket map"));
            return XDP_DROP;
        }

        for (int i = 0; i < LAMBDAS; i++) {

            if (no_stream_j)
                my_mean_and_std_dev->mean_j = 0;
            else
                my_mean_and_std_dev->mean_j = socket_stream_j->dumped_IS[i].LS / socket_stream_j->dumped_IS[i].w;
        
            my_mean_and_std_dev->mean_i = socket_dsi_fd->dumped_IS[i].LS / socket_dsi_fd->dumped_IS[i].w;

            my_mean_and_std_dev->std_dev_i = squareRoot(socket_dsi_fd->dumped_IS[i].SS / socket_dsi_fd->dumped_IS[i].w, my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, 0);
            
            if (no_stream_j)
                my_mean_and_std_dev->std_dev_j = 0;
            else
                my_mean_and_std_dev->std_dev_j = squareRoot(socket_stream_j->dumped_IS[i].SS / socket_stream_j->dumped_IS[i].w, my_mean_and_std_dev->mean_j * my_mean_and_std_dev->mean_j, 0);
            
            a = socket_dsi_fd->dumped_IS[i].SS / socket_dsi_fd->dumped_IS[i].w;
            b = socket_dsi_fd->dumped_IS[i].LS / socket_dsi_fd->dumped_IS[i].w * socket_dsi_fd->dumped_IS[i].LS / socket_dsi_fd->dumped_IS[i].w;
            
            //1D

            // Weight
            my_final_package->my_features.packet_features[i].socket_1D.w = socket_dsi_fd->dumped_IS[i].w;
            // Mean = LS/w
            my_final_package->my_features.packet_features[i].socket_1D.mean = socket_dsi_fd->dumped_IS[i].LS / socket_dsi_fd->dumped_IS[i].w;
            // Standard Deviation = sqrt( abs(SS/w - (LS/w)^2) )
            my_final_package->my_features.packet_features[i].socket_1D.std_dev = a < b ? (b - a) : (a - b);
            
            //2D
            
            // Magnitude = sqrt( mean_i^2 + mean_j^2 )
            my_final_package->my_features.packet_features[i].socket_2D.magnitude = squareRoot(my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, my_mean_and_std_dev->mean_j * my_mean_and_std_dev->mean_j, 1);
            
            // Radius = sqrt( var_i^2 + var_j^2 )
            my_final_package->my_features.packet_features[i].socket_2D.radius = squareRoot(my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_i, my_mean_and_std_dev->std_dev_j * my_mean_and_std_dev->std_dev_j, 1);
            
            // Approximated Covariance = SRij / (wi + wj)
            if (SR_socket[i] >= 0) {
                if (no_stream_j)
                        my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = ((unsigned long) SR_socket[i]) / socket_dsi_fd->dumped_IS[i].w;
                    else
                        my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = ((unsigned long) SR_socket[i]) / (socket_dsi_fd->dumped_IS[i].w + socket_stream_j->dumped_IS[i].w);
                
            }
            else {
                if (no_stream_j)
                    my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = ((unsigned long)(-1 * SR_socket[i])) / socket_dsi_fd->dumped_IS[i].w;
                else
                    my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = ((unsigned long)(-1 * SR_socket[i])) / (socket_dsi_fd->dumped_IS[i].w + socket_stream_j->dumped_IS[i].w);
                
                my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = -1 * ((long int) my_final_package->my_features.packet_features[i].socket_2D.aprx_cov);
            }

            // Correlation Coefficient = Approx.Cov / (std_dev_i * std_dev_j)
            if (my_mean_and_std_dev->std_dev_j == 0 || my_mean_and_std_dev->std_dev_i == 0)
                my_final_package->my_features.packet_features[i].socket_2D.corr_coeff = 0;
            else {
                my_final_package->my_features.packet_features[i].socket_2D.corr_coeff = (my_final_package->my_features.packet_features[i].socket_2D.aprx_cov) / (my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_j);
                
                //if (my_final_package->my_features.packet_features[i].socket_2D.corr_coeff > 100000)
                //    my_final_package->my_features.packet_features[i].socket_2D.corr_coeff = 100000;

                //if (my_final_package->my_features.packet_features[i].socket_2D.corr_coeff < -100000)
                //    my_final_package->my_features.packet_features[i].socket_2D.corr_coeff = -100000;
                
            }
        }

    }
    else  {

        // if no socket (no ports), everything is ZERO
        for (int i = 0; i < LAMBDAS; i++) {

            my_final_package->my_features.packet_features[i].socket_1D.w = 0;
            my_final_package->my_features.packet_features[i].socket_1D.mean = 0;
            my_final_package->my_features.packet_features[i].socket_1D.std_dev = 0;
            my_final_package->my_features.packet_features[i].socket_2D.magnitude = 0;
            my_final_package->my_features.packet_features[i].socket_2D.radius = 0;
            my_final_package->my_features.packet_features[i].socket_2D.aprx_cov = 0;
            my_final_package->my_features.packet_features[i].socket_2D.corr_coeff = 0;
        
        }
    }

    //bpf_trace_printk("Feature computation SOCKET ok\n");

      // --------------------------------------------------------------------- \\
     // ---------------- FEATURES COMPUTATION for CHANNEL MAP ----------------- \\
    // ------------------------------------------------------------------------- \\

    channel_dsi_fd = bpf_map_lookup_elem(&channel_map, &(my_keys->k_c));

    if (channel_dsi_fd == NULL) {
        bpf_trace_printk("Drop channel map", sizeof("Drop channel map"));
        return XDP_DROP;
    }

    struct all_dumped_IS_t *channel_stream_j = bpf_map_lookup_elem(&channel_map, &(my_support_keys->k_support_ip_j));

    if (channel_stream_j == NULL) {
        
        for (int i = 0; i < LAMBDAS; i++) {

            a = channel_dsi_fd->dumped_IS[i].SS / channel_dsi_fd->dumped_IS[i].w;
            b = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w * channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            
            my_mean_and_std_dev->mean_j = 0;
            
            my_mean_and_std_dev->mean_i = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            my_mean_and_std_dev->std_dev_i = squareRoot(channel_dsi_fd->dumped_IS[i].SS / channel_dsi_fd->dumped_IS[i].w, my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, 0);
        
            //1D
            // Weight
            my_final_package->my_features.packet_features[i].channel_1D.w = channel_dsi_fd->dumped_IS[i].w;
            // Mean = LS/w
            my_final_package->my_features.packet_features[i].channel_1D.mean = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            // Standard Deviation = sqrt( abs(SS/w - (LS/w)^2) )
            my_final_package->my_features.packet_features[i].channel_1D.std_dev = a < b ? (b - a) : (a - b);
            
            //2D
            // Magnitude = sqrt( mean_i^2 + mean_j^2 )
            my_final_package->my_features.packet_features[i].channel_2D.magnitude = squareRoot(my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, my_mean_and_std_dev->mean_j * my_mean_and_std_dev->mean_j, 1);
            
            // Radius = sqrt( var_i^2 + var_j^2 )
            my_final_package->my_features.packet_features[i].channel_2D.radius = squareRoot(my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_i, my_mean_and_std_dev->std_dev_j * my_mean_and_std_dev->std_dev_j, 1);
            
            // Approximated Covariance = SRij / (wi + wj)
            if (SR_channel[i] >= 0) {

                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = ((unsigned long) SR_channel[i]) / channel_dsi_fd->dumped_IS[i].w;
            }
            else {

                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = ((unsigned long)(-1 * SR_channel[i])) / channel_dsi_fd->dumped_IS[i].w;
                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = -1 * ((long int) my_final_package->my_features.packet_features[i].channel_2D.aprx_cov);
            }

            // Correlation Coefficient = Approx.Cov / (std_dev_i * std_dev_j)
            if (my_mean_and_std_dev->std_dev_j == 0 || my_mean_and_std_dev->std_dev_i == 0)
                
                my_final_package->my_features.packet_features[i].channel_2D.corr_coeff = 0;
            
            else {
                my_final_package->my_features.packet_features[i].channel_2D.corr_coeff = (my_final_package->my_features.packet_features[i].channel_2D.aprx_cov) / (my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_j);
                
            }
        }

    }
    else {

        for (int i = 0; i < LAMBDAS; i++) {

            a = channel_dsi_fd->dumped_IS[i].SS / channel_dsi_fd->dumped_IS[i].w;
            b = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w * channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            
            my_mean_and_std_dev->mean_j = channel_stream_j->dumped_IS[i].LS / channel_stream_j->dumped_IS[i].w;
            
            my_mean_and_std_dev->mean_i = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            my_mean_and_std_dev->std_dev_i = squareRoot(channel_dsi_fd->dumped_IS[i].SS / channel_dsi_fd->dumped_IS[i].w, my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, 0);
            
            //1D
            // Weight
            my_final_package->my_features.packet_features[i].channel_1D.w = channel_dsi_fd->dumped_IS[i].w;
            // Mean = LS/w
            my_final_package->my_features.packet_features[i].channel_1D.mean = channel_dsi_fd->dumped_IS[i].LS / channel_dsi_fd->dumped_IS[i].w;
            // Standard Deviation = sqrt( abs(SS/w - (LS/w)^2) )
            my_final_package->my_features.packet_features[i].channel_1D.std_dev = a < b ? (b - a) : (a - b);
            
            //2D
            // Magnitude = sqrt( mean_i^2 + mean_j^2 )
            my_final_package->my_features.packet_features[i].channel_2D.magnitude = squareRoot(my_mean_and_std_dev->mean_i * my_mean_and_std_dev->mean_i, my_mean_and_std_dev->mean_j * my_mean_and_std_dev->mean_j, 1);
            
            // Radius = sqrt( var_i^2 + var_j^2 )
            my_final_package->my_features.packet_features[i].channel_2D.radius = squareRoot(my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_i, my_mean_and_std_dev->std_dev_j * my_mean_and_std_dev->std_dev_j, 1);
            
            // Approximated Covariance = SRij / (wi + wj)
            if (SR_channel[i] >= 0) {
                
                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = ((unsigned long) SR_channel[i]) / (channel_dsi_fd->dumped_IS[i].w + channel_stream_j->dumped_IS[i].w);
                
            }
            else {
                
                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = ((unsigned long)(-1 * SR_channel[i])) / (channel_dsi_fd->dumped_IS[i].w + channel_stream_j->dumped_IS[i].w);
                my_final_package->my_features.packet_features[i].channel_2D.aprx_cov = -1 * ((long int) my_final_package->my_features.packet_features[i].channel_2D.aprx_cov);
            }

            // Correlation Coefficient = Approx.Cov / (std_dev_i * std_dev_j)
            if (my_mean_and_std_dev->std_dev_j == 0 || my_mean_and_std_dev->std_dev_i == 0)
                
                my_final_package->my_features.packet_features[i].channel_2D.corr_coeff = 0;
            
            else {
                
                my_final_package->my_features.packet_features[i].channel_2D.corr_coeff = (my_final_package->my_features.packet_features[i].channel_2D.aprx_cov) / (my_mean_and_std_dev->std_dev_i * my_mean_and_std_dev->std_dev_j);
            }
        }

    }

    return XDP_PASS;   // We don't care about the packet
}
