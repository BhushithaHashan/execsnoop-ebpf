CLANG      ?= clang
LLVM_STRIP ?= llvm-strip
ARCH       := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
MULTIARCH  := /usr/include/$(shell uname -m)-linux-gnu

CFLAGS     := -Wall -O2
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I$(MULTIARCH)

all: execsnoop.bpf.o execsnoop

execsnoop.bpf.o: execsnoop.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

execsnoop: execsnoop.c
	$(CC) $(CFLAGS) -o $@ $< -lbpf -lelf

clean:
	rm -f execsnoop execsnoop.bpf.o

.PHONY: all clean   
