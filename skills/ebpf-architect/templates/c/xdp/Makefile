# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Build: make          Run: sudo ./xdp_fw -i eth0 -d 10.0.0.0/8        Clean: make clean
# Needs: clang, bpftool, libbpf (1.0+), libelf, zlib. Run scripts/check_env.sh first.

APP      := xdp_fw
CLANG    ?= clang
BPFTOOL  ?= bpftool
CC       ?= cc
ARCH     := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/ppc64le/powerpc/;s/riscv64/riscv/;s/s390x/s390/;s/loongarch64/loongarch/')
OUTPUT   := .output

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf) -lelf -lz

CFLAGS     := -g -O2 -Wall -Wextra $(LIBBPF_CFLAGS) -I$(OUTPUT) -I.
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v3 -D__TARGET_ARCH_$(ARCH) $(LIBBPF_CFLAGS) -I$(OUTPUT) -I.

.PHONY: all clean lint
all: $(APP)

$(OUTPUT):
	mkdir -p $@

$(OUTPUT)/vmlinux.h: | $(OUTPUT)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(OUTPUT)/$(APP).bpf.o: $(APP).bpf.c $(APP).h $(OUTPUT)/vmlinux.h | $(OUTPUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUTPUT)/$(APP).skel.h: $(OUTPUT)/$(APP).bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(APP): $(APP).c $(APP).h $(OUTPUT)/$(APP).skel.h
	$(CC) $(CFLAGS) $< $(LIBBPF_LIBS) -o $@

EBPF_LINT ?= ../../../scripts/ebpf_lint.py

lint:
	python3 $(EBPF_LINT) $(APP).bpf.c --strict

clean:
	rm -rf $(OUTPUT) $(APP)
