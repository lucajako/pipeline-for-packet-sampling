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

//#define ULONG_MAX 18446744073709551615
#define ULONG_MAX 0xffffffffffffffff
#define ETH_P_IP        0x0800                /* Internet Protocol packet        */
#define ETH_P_ARP        0x0806                /* Address Resolution packet        */
#define ETH_P_IPV6        0x86DD                /* IPv6 over bluebook                */
#define IPPROTO_ICMPV6 58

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

    // To point at the beginning and the end of the packet
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    my_final_package->my_packet.pkt_len = data_end - data;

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

            //bpf_trace_printk("TCP v4 \n", sizeof("TCP v4 \n"), 0);
            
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

    return XDP_PASS;   // We don't care about the packet
}
