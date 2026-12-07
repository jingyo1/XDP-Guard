#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "xdp_guard.h"

#define COOLDOWN_NS (30ULL * 1000000000ULL) // 테스트용으로 30초 후 자동 차단 해제 설정

static volatile bool exiting = false;
static int blacklist_fd = -1;

static void sig_handler(int sig) {
    exiting = true;
}

static __u64 get_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

// 1. 국내 3사 핵심 CIDR 대역 LPM_TRIE 등록
static void load_kr_isp_prefixes(int trie_fd) {
    const char *kr_cidrs[] = {
        "175.223.0.0/16", "211.234.0.0/16", // SKT
        "118.235.0.0/16", "211.246.0.0/16", // KT
        "106.101.0.0/16", "117.111.0.0/16"  // LGU+
    };
    __u8 val = 1;

    for (size_t i = 0; i < sizeof(kr_cidrs) / sizeof(kr_cidrs[0]); i++) {
        char ip_str[32];
        int prefix_len = 0;
        sscanf(kr_cidrs[i], "%31[^/]/%d", ip_str, &prefix_len);

        struct lpm_key key = { .prefixlen = prefix_len };
        inet_pton(AF_INET, ip_str, &key.ip);
        bpf_map_update_elem(trie_fd, &key, &val, BPF_ANY);
    }
}

// 2. 테스트용 내부 IoT 기기 프로필 등록
static void register_test_devices(int device_fd) {
    __u32 cam_ip, sensor_ip, qemu_eth0_ip;
    inet_pton(AF_INET, "192.168.1.10", &cam_ip);
    inet_pton(AF_INET, "192.168.1.20", &sensor_ip);
    inet_pton(AF_INET, "10.0.2.15", &qemu_eth0_ip);

    // Class A: IP 카메라 (TCP 554, 1Mbps 제한)
    struct device_profile cam_prof = {
        .dev_type = DEV_CLASS_A,
        .allowed_proto = IPPROTO_TCP,
        .allowed_port = 554,
        .base_max_bps = 1000000ULL,
        .active_sessions = 1
    };
    bpf_map_update_elem(device_fd, &cam_ip, &cam_prof, BPF_ANY);
    bpf_map_update_elem(device_fd, &qemu_eth0_ip, &cam_prof, BPF_ANY);

    // Class B: 소형 센서 (최대 50 PPS)
    struct device_profile sensor_prof = {
        .dev_type = DEV_CLASS_B,
        .max_pps = 50
    };
    bpf_map_update_elem(device_fd, &sensor_ip, &sensor_prof, BPF_ANY);
}

// 3. RingBuffer 차단 이벤트 수신 콜백
static int handle_event(void *ctx, void *data, size_t data_sz) {
    const struct drop_event *e = data;
    __u64 now = get_monotonic_ns();
    char ip_buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &e->target_ip, ip_buf, sizeof(ip_buf));

    bpf_map_update_elem(blacklist_fd, &e->target_ip, &now, BPF_ANY);

    printf("[BLOCK] Direction: %-18s | Target IP: %-15s | Port: %-5u | Reason: %d\n",
           e->is_inbound ? "INBOUND(Attacker)" : "OUTBOUND(IoT)",
           ip_buf, e->port, e->reason);
    return 0;
}

// 4. Cool-down 만료 항목 자동 해제
static void cleanup_expired_blacklist(void) {
    __u32 key, next_key;
    __u64 blocked_ts;
    __u64 now = get_monotonic_ns();

    int ret = bpf_map_get_next_key(blacklist_fd, NULL, &key);
    while (ret == 0) {
        ret = bpf_map_get_next_key(blacklist_fd, &key, &next_key);
        if (bpf_map_lookup_elem(blacklist_fd, &key, &blocked_ts) == 0) {
            if (now - blocked_ts >= COOLDOWN_NS) {
                char ip_buf[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &key, ip_buf, sizeof(ip_buf));
                bpf_map_delete_elem(blacklist_fd, &key);
                printf("[UNBLOCK] Cool-down expired for IP: %s\n", ip_buf);
            }
        }
        key = next_key;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <ifname1> [ifname2 ...]\n", argv[0]);
        return 1;
    }

    int num_ifs = argc - 1;
    int ifindices[16];
    if (num_ifs > 16) {
        fprintf(stderr, "Too many interfaces (max 16)\n");
        return 1;
    }

    for (int i = 0; i < num_ifs; i++) {
        ifindices[i] = if_nametoindex(argv[i + 1]);
        if (!ifindices[i]) {
            perror("if_nametoindex");
            return 1;
        }
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    struct bpf_object *obj = bpf_object__open_file("xdp_guard.bpf.o", NULL);
    if (!obj || bpf_object__load(obj)) {
        fprintf(stderr, "Failed to open/load BPF object\n");
        return 1;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "xdp_guard_prog");
    int prog_fd = bpf_program__fd(prog);

    blacklist_fd = bpf_object__find_map_fd_by_name(obj, "blacklist_map");
    int device_fd = bpf_object__find_map_fd_by_name(obj, "device_map");
    int trie_fd   = bpf_object__find_map_fd_by_name(obj, "kr_isp_trie");
    int rb_fd     = bpf_object__find_map_fd_by_name(obj, "events");

    load_kr_isp_prefixes(trie_fd);
    register_test_devices(device_fd);

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        return 1;
    }

    // 전달받은 모든 인터페이스(WAN, LAN)에 XDP 프로그램 부착
    for (int i = 0; i < num_ifs; i++) {
        if (bpf_xdp_attach(ifindices[i], prog_fd, XDP_FLAGS_SKB_MODE, NULL) < 0) {
            fprintf(stderr, "Failed to attach XDP on %s\n", argv[i + 1]);
            for (int j = 0; j < i; j++) {
                bpf_xdp_detach(ifindices[j], XDP_FLAGS_SKB_MODE, NULL);
            }
            return 1;
        }
        printf("Attached XDP-Guard on %s (ifindex: %d)\n", argv[i + 1], ifindices[i]);
    }

    printf("XDP-Guard running (Ctrl+C to stop)...\n");

    while (!exiting) {
        ring_buffer__poll(rb, 100);
        cleanup_expired_blacklist();
    }

    for (int i = 0; i < num_ifs; i++) {
        bpf_xdp_detach(ifindices[i], XDP_FLAGS_SKB_MODE, NULL);
    }
    ring_buffer__free(rb);
    bpf_object__close(obj);
    printf("\nDetached from all interfaces and exited cleanly.\n");
    return 0;
}