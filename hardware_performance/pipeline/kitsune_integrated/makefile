BPF_CLANG ?= clang
BPF_LLVM_STRIP ?= llvm-strip
BPF_CFLAGS := -g -O2 -Wall -target bpf -D __TARGET_ARCH_x86
LIBBPF_DIR_INCLUDE ?= /home/bonsai/Desktop/matching_the_high_speed_throughput/throughput_analysis/fe/libbpf/include#/libbpf.so.1
LIBBPF_DIR_LIB ?= /home/bonsai/Desktop/matching_the_high_speed_throughput/throughput_analysis/fe/libbpf/src#/libbpf.so.1
PYTHON_CFLAGS := $(shell python3-config --includes)
PYTHON_LDFLAGS := $(shell python3-config --embed --ldflags)
IFACE ?= enp2s0f0np0
LIBBPFA ?= /home/bonsai/Desktop/matching_the_high_speed_throughput/throughput_analysis/fe/libbpf/src/libbpf.a
VMLINUX_H := vmlinux.h
VMLINUX_BTF := /sys/kernel/btf/vmlinux

# what make is going to execute
all: fe_ring_kern_kitsune.o fe_ring_kern_kitsune.skel.h fe_ring_user_kitsune

# to generate vmlinux.h if not already present
$(VMLINUX_H): 
	bpftool btf dump file $(VMLINUX_BTF) format c > $(VMLINUX_H)

# to complie the kernel BPF object with debug info
fe_ring_kern_kitsune.o: fe_ring_kern_kitsune.c
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

# to generate skeleton from unstripped .o file
fe_ring_kern_kitsune.skel.h: fe_ring_kern_kitsune.o
	bpftool gen skeleton $< > $@

# to build user-space binary
fe_ring_user_kitsune: fe_ring_user_kitsune.c
	gcc -g -O2 -Wall  \
		$< kitsune_bridge.c \
		-o $@ \
		-I $(LIBBPF_DIR_INCLUDE) \
		$(PYTHON_CFLAGS) \
		$(LIBBPFA) \
		$(PYTHON_LDFLAGS) \
		-lelf -lz -lm
	
#gcc -02 -g fe_ring_user_kitsune.c kitsune_bridge.c -o fe_ring_user_kitsune $(python3-config --includes) $(python3-config --embed --ldflags) -lbpf -lelf -lz -lm

# Optional: manual target to strip kernel .o (not required for building)
strip:
	$(BPF_LLVM_STRIP) fe_ring_kern_kitsune.o

execute:
	sudo taskset -c 3 ./fe_ring_user_kitsune $(IFACE)

# to clean the directory from the previous compilation result
clean:
	rm -f fe_ring_kern_kitsune.o fe_ring_kern_kitsune.skel.h fe_ring_user_kitsune