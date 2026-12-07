CLANG ?= clang
GCC ?= gcc
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_SRC = xdp_guard.bpf.c
BPF_OBJ = xdp_guard.bpf.o
USER_SRC = main.c
USER_BIN = xdp_guard

all: $(BPF_OBJ) $(USER_BIN)

$(BPF_OBJ): $(BPF_SRC) xdp_guard.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(shell uname -m)-linux-gnu -c $(BPF_SRC) -o $(BPF_OBJ)

$(USER_BIN): $(USER_SRC) xdp_guard.h
	$(GCC) $(USER_SRC) -o $(USER_BIN) -lbpf -lelf -lz

clean:
	rm -f $(BPF_OBJ) $(USER_BIN)