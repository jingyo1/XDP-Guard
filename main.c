#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* 기존 커널 BPF 맵과 동일한 구조체 유지 (커널 코드 수정 불필요) */
#define DEV_CLASS_A 1
#define DEV_CLASS_B 2
#define COOLDOWN_NS (60ULL * 1000000000ULL)

struct lpm_key {
    __u32 prefixlen;
    __u32 ip;
};

struct device_profile {
    __u8  dev_type;
    __u8  allowed_proto;
    __u16 allowed_port;
    __u64 base_max_bps;
    __u32 active_sessions;
    __u32 max_pps;
};

struct drop_event {
    __u8  is_inbound;
    __u16 port;
    __u32 target_ip;
    __u32 reason;
};

/* 1단계: DHCP Option 분석 결과 저장 테이블 */
#define MAX_CANDIDATES 128
struct iot_candidate {
    __u32 ip;
    bool  is_embedded_iot;
    bool  classified;
};

static struct iot_candidate candidates[MAX_CANDIDATES];
static int candidate_count = 0;

static volatile bool exiting = false;
static int blacklist_fd = -1;
static int device_fd = -1;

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

static void register_iot_candidate(__u32 ip, bool is_iot) {
    for (int i = 0; i < candidate_count; i++) {
        if (candidates[i].ip == ip) {
            candidates[i].is_embedded_iot = is_iot;
            candidates[i].classified = false;
            return;
        }
    }
    if (candidate_count < MAX_CANDIDATES) {
        candidates[candidate_count].ip = ip;
        candidates[candidate_count].is_embedded_iot = is_iot;
        candidates[candidate_count].classified = false;
        candidate_count++;
    }
}

static struct iot_candidate *find_iot_candidate(__u32 ip) {
    for (int i = 0; i < candidate_count; i++) {
        if (candidates[i].ip == ip) {
            return &candidates[i];
        }
    }
    return NULL;
}

// 2-1. [1단계] DHCP Option(Option 55, 60) 기반 임베디드 IoT 여부 판별
static void parse_dhcp_options(const __u8 *dhcp, ssize_t dhcp_len) {
    if (dhcp_len < 240) return;
    if (dhcp[236] != 99 || dhcp[237] != 130 || dhcp[238] != 83 || dhcp[239] != 99) return;

    __u32 requested_ip = 0;
    bool has_vendor_embedded = false;
    bool is_general_os = false;
    int opt55_len = 0;

    ssize_t idx = 240;
    while (idx < dhcp_len) {
        __u8 opt = dhcp[idx++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (idx >= dhcp_len) break;

        __u8 opt_len = dhcp[idx++];
        if (idx + opt_len > dhcp_len) break;

        if (opt == 50 && opt_len == 4) {
            memcpy(&requested_ip, &dhcp[idx], 4);
        } else if (opt == 55) {
            opt55_len = opt_len;
        } else if (opt == 60) {
            char vendor[128] = {0};
            size_t copy_len = opt_len < sizeof(vendor) - 1 ? opt_len : sizeof(vendor) - 1;
            memcpy(vendor, &dhcp[idx], copy_len);

            if (strstr(vendor, "MSFT") || strstr(vendor, "android") || strstr(vendor, "iOS")) {
                is_general_os = true;
            } else if (strstr(vendor, "udhcp") || strstr(vendor, "lwip") || strstr(vendor, "RTOS")) {
                has_vendor_embedded = true;
            }
        }
        idx += opt_len;
    }

    if (requested_ip == 0) return;

    bool is_iot = (!is_general_os) && (has_vendor_embedded || (opt55_len > 0 && opt55_len <= 8));
    register_iot_candidate(requested_ip, is_iot);

    char ip_buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &requested_ip, ip_buf, sizeof(ip_buf));
    printf("[DHCP-1ST] IP: %-15s | Opt55_Len: %2d | Result: %s\n",
           ip_buf, opt55_len, is_iot ? "Embedded IoT" : "General OS (Bypass)");
}

// 2-2. [2단계] IoT 후보 단말의 초기 프로토콜·포트 조합으로 Class A/B 등록
static void classify_by_protocol_port(__u32 src_ip, __u8 proto, __u16 dst_port) {
    struct iot_candidate *cand = find_iot_candidate(src_ip);

    // 1단계에서 임베디드 IoT로 확인된 단말만 분류 (이미 등록된 경우 스킵)
    if (!cand || !cand->is_embedded_iot || cand->classified) {
        return;
    }

    struct device_profile prof = {0};
    bool matched = false;

    // Class A: IP 카메라 등 영상 스트리밍 (TCP 554 RTSP, TCP 1935 RTMP)
    if (proto == IPPROTO_TCP && (dst_port == 554 || dst_port == 1935)) {
        prof.dev_type = DEV_CLASS_A;
        prof.allowed_proto = proto;
        prof.allowed_port = dst_port;
        prof.base_max_bps = 1000000ULL;
        prof.active_sessions = 1;
        matched = true;
    }
    // Class B: 소형 센서 (UDP 8888, CoAP 5683, MQTT 1883)
    else if ((proto == IPPROTO_UDP && (dst_port == 8888 || dst_port == 5683)) ||
             (proto == IPPROTO_TCP && dst_port == 1883)) {
        prof.dev_type = DEV_CLASS_B;
        prof.max_pps = 50;
        matched = true;
    }

    if (matched) {
        bpf_map_update_elem(device_fd, &src_ip, &prof, BPF_ANY);
        cand->classified = true;

        char ip_buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &src_ip, ip_buf, sizeof(ip_buf));
        printf("[CLASSIFY-2ND] IP: %-15s | Proto: %u, Port: %-5u -> %s\n",
               ip_buf, proto, dst_port,
               prof.dev_type == DEV_CLASS_A ? "CLASS_A" : "CLASS_B");
    }
}

// 유저 공간 모니터 소켓 패킷 처리 (DHCP 분석 + 초기 트래픽 프로토콜/포트 추출)
static void process_monitor_packet(const __u8 *buf, ssize_t len) {
    if (len < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))) return;

    const struct ethhdr *eth = (const struct ethhdr *)buf;
    if (ntohs(eth->h_proto) != ETH_P_IP) return;

    const struct iphdr *ip = (const struct iphdr *)(buf + sizeof(struct ethhdr));
    int ip_hdr_len = ip->ihl * 4;
    if (len < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len)) return;

    if (ip->protocol == IPPROTO_UDP) {
        if (len < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len + sizeof(struct udphdr))) return;
        const struct udphdr *udp = (const struct udphdr *)((const __u8 *)ip + ip_hdr_len);
        __u16 dport = ntohs(udp->dest);

        if (dport == 67) {
            const __u8 *dhcp = (const __u8 *)udp + sizeof(struct udphdr);
            ssize_t dhcp_len = len - ((const __u8 *)dhcp - buf);
            parse_dhcp_options(dhcp, dhcp_len);
        } else {
            classify_by_protocol_port(ip->saddr, IPPROTO_UDP, dport);
        }
    } else if (ip->protocol == IPPROTO_TCP) {
        if (len < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len + sizeof(struct tcphdr))) return;
        const struct tcphdr *tcp = (const struct tcphdr *)((const __u8 *)ip + ip_hdr_len);
        __u16 dport = ntohs(tcp->dest);
        classify_by_protocol_port(ip->saddr, IPPROTO_TCP, dport);
    }
}

// 3. RingBuffer 차단 이벤트 수신 콜백 (기존 코드 그대로 유지)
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
    device_fd    = bpf_object__find_map_fd_by_name(obj, "device_map");
    int trie_fd  = bpf_object__find_map_fd_by_name(obj, "kr_isp_trie");
    int rb_fd    = bpf_object__find_map_fd_by_name(obj, "events");

    load_kr_isp_prefixes(trie_fd);

    // 유저 공간 프로파일링용 Non-blocking 소켓
    int mon_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (mon_sock >= 0) {
        int flags = fcntl(mon_sock, F_GETFL, 0);
        fcntl(mon_sock, F_SETFL, flags | O_NONBLOCK);
    }

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        if (mon_sock >= 0) close(mon_sock);
        return 1;
    }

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

    __u8 pkt_buf[2048];
    while (!exiting) {
        if (mon_sock >= 0) {
            ssize_t rx_len = recvfrom(mon_sock, pkt_buf, sizeof(pkt_buf), 0, NULL, NULL);
            if (rx_len > 0) {
                process_monitor_packet(pkt_buf, rx_len);
            }
        }
        ring_buffer__poll(rb, 100);
        cleanup_expired_blacklist();
    }

    for (int i = 0; i < num_ifs; i++) {
        bpf_xdp_detach(ifindices[i], XDP_FLAGS_SKB_MODE, NULL);
    }
    if (mon_sock >= 0) close(mon_sock);
    ring_buffer__free(rb);
    bpf_object__close(obj);
    printf("\nDetached from all interfaces and exited cleanly.\n");
    return 0;
}
