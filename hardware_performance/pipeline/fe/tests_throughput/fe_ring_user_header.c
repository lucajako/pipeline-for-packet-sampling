/*
https://eci.intel.com/docs/3.0.2/development/tsnrefsw/bpf-xdp.html
libraries:
sudo apt install libbpf-dev clang llvm build-essential

git clone https://github.com/libbpf/libbpf.git
cd libbpf/src
make
sudo make install
sudo ldconfig

*/

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <arpa/inet.h>
#include </usr/include/bpf/libbpf.h>
#include </usr/include/bpf/bpf.h>
#include <linux/if_link.h>
#include "my_datatype.h"
#include "fe_ring_kern_header.skel.h"

#define ETH_P_IP        0x0800                /* Internet Protocol packet        */
#define ETH_P_ARP       0x0806                /* Address Resolution packet        */
#define ETH_P_IPV6      0x86DD                /* IPv6 over bluebook    */

static volatile bool exiting = false;

static void handle_signal(int sig) {
    exiting = true;
}

int main(int argc, char **argv) {
    struct fe_ring_kern_header *skel;
    int err;
    int attached = 0;
    int ifindex;

    // Set up signal handlers
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <ifname>\n", argv[0]);
        return 1;
    }

    ifindex = if_nametoindex(argv[1]);
    if (ifindex == 0) {
        perror("if_nametoindex");
        return 1;
    }

    // Load and verify BPF program
    skel = fe_ring_kern_header__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    // Attach the XDP program
    err = fe_ring_kern_header__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF program: %d\n", err);
        goto cleanup;
    }

    // Attach XDP program to the specified interface //XDP_FLAGS_SKB_MODE
    err = bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_ingress), XDP_FLAGS_DRV_MODE, NULL);
    //err = bpf_set_link_xdp_fd(ifindex, bpf_program__fd(skel->progs.xdp_ingress), XDP_FLAGS_DRV_MODE); //elder version, XDP_FLAGS_DRV_MODE corresponds to 4
    // Intel ECI enables Linux eXpress Data Path (XDP) Native Mode (for example, XDP_FLAGS_DRV_MODE )
    if (err < 0) {
        fprintf(stderr, "Failed to attach to interface %d: %s\n", ifindex, strerror(-err));
        goto cleanup;
    }

    attached = 1;

    printf("Successfully attached XDP program to interface %d\n", ifindex);

    // Waiting for an interrupt from the user space
    while (!exiting) {
        sleep(20000);
    }

    printf("Exiting...\n");

cleanup:
    /* Clean up */
    fe_ring_kern_header__destroy(skel);
    if (attached){//SKB_MODE
        bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, NULL);
        //bpf_set_link_xdp_fd(ifindex, -1, XDP_FLAGS_DRV_MODE);
        printf("Successfully DEtached XDP program from interface %d\n", ifindex);
    }
    return err < 0 ? 1 : 0;
}
