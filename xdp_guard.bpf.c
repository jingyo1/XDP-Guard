#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "xdp_guard.h"

// 설정 상수 (예: 내부망 192.168.1.0/24)
#define LAN_SUBNET_NET  0x0001A8C0 // 192.168.1.0 (Network Byte Order)
#define LAN_MASK_NET    0x00FFFFFF // 255.255.255.0
#define ONE_SEC_NS      1000000000ULL
#define IAT_TOLERANCE_NS 20000000ULL // 100 us 이내 오차면 기계적 일정 간격으로 간주
#define IAT_FIXED_LIMIT  10        // 연속 10회 일정 간격 시 탐지

/* ==================== eBPF Maps ==================== */

// 1. 통합 블랙리스트 맵 (Key: IPv4 - Outbound 격리 기기 IP & Inbound 차단 외부 IP)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64); // 차단된 시각 (ns) - Cool-down 해제용
} blacklist_map SEC(".maps");

// 2. 등록된 내부 IoT 기기 프로필 맵 (Key: 내부 기기 IPv4)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct device_profile);
} device_map SEC(".maps");

// 3. 국내 3사(SKT/KT/LGU+) CIDR 대역 맵 (Key: lpm_key, Value: 1)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 2048);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key);
    __type(value, __u8);
} kr_isp_trie SEC(".maps");

// 4. 트래픽 및 IAT 상태 추적 맵 (Key: IPv4)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct flow_stats);
} stats_map SEC(".maps");

// 5. 유저스페이스 알림용 RingBuffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* ==================== Helper Functions ==================== */

static __always_inline int is_lan_ip(__u32 ip) {
    return (ip & LAN_MASK_NET) == LAN_SUBNET_NET;
}

static __always_inline int is_domestic_ip(__u32 ip) {
    struct lpm_key key = { .prefixlen = 32, .ip = ip };
    return bpf_map_lookup_elem(&kr_isp_trie, &key) != NULL;
}

static __always_inline void submit_event(__u8 is_inbound, __u8 *mac, __u32 target_ip, __u16 port, __u8 reason) {
    struct drop_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;
    e->is_inbound = is_inbound;
    __builtin_memcpy(e->mac, mac, 6);
    e->target_ip = target_ip;
    e->port = port;
    e->reason = reason;
    bpf_ringbuf_submit(e, 0);
}

// 통계 및 IAT 일정성 업데이트 함수 (정수 뺄셈 기반)
static __always_inline struct flow_stats* update_stats(__u32 key_ip, __u64 now, __u32 pkt_len, int is_zero_pl) {
    struct flow_stats *st = bpf_map_lookup_elem(&stats_map, &key_ip);
    if (!st) {
        struct flow_stats init_st = {
            .window_start_ns = now,
            .last_pkt_ns = now,
            .pkt_count = 1,
            .byte_count = pkt_len,
            .zero_pl_count = is_zero_pl ? 1 : 0,
        };
        bpf_map_update_elem(&stats_map, &key_ip, &init_st, BPF_ANY);
        return bpf_map_lookup_elem(&stats_map, &key_ip);
    }

    // 1. IAT(패킷 간격) 일정성 검사
    __u64 delta = now - st->last_pkt_ns;
    if (st->prev_delta_ns > 0) {
        __u64 diff = (delta > st->prev_delta_ns) ? (delta - st->prev_delta_ns) : (st->prev_delta_ns - delta);
        if (diff <= IAT_TOLERANCE_NS) {
            st->stable_iat_cnt++;
        } else {
            st->stable_iat_cnt = 0;
        }
    }
    st->prev_delta_ns = delta;
    st->last_pkt_ns = now;

    // 2. 1초 슬라이딩 윈도우 리셋 또는 누적
    if (now - st->window_start_ns >= ONE_SEC_NS) {
        st->window_start_ns = now;
        st->pkt_count = 1;
        st->byte_count = pkt_len;
        st->zero_pl_count = is_zero_pl ? 1 : 0;
    } else {
        st->pkt_count++;
        st->byte_count += pkt_len;
        if (is_zero_pl) st->zero_pl_count++;
    }
    return st;
}

/* ==================== Main XDP Hook ==================== */

SEC("xdp")
int xdp_guard_prog(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // 1. L2 Ethernet 파싱
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    // 2. L3 IPv4 파싱
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return XDP_PASS;
    __u32 ip_hdr_len = iph->ihl * 4;
    if (ip_hdr_len < sizeof(*iph) || (void *)iph + ip_hdr_len > data_end) return XDP_PASS;

    __u32 src_ip = iph->saddr;
    __u32 dst_ip = iph->daddr;
    __u32 total_pkt_len = data_end - data;
    __u64 now = bpf_ktime_get_ns();

    // [공통 Fast Path 1] 블랙리스트 조회 (출발지 IP가 차단 목록에 있으면 즉시 Silent Drop)
    static __u32 last_bl_ip = 0;
    if (bpf_map_lookup_elem(&blacklist_map, &src_ip)) {
        if (last_bl_ip != src_ip) {
            last_bl_ip = src_ip;
            submit_event(0, eth->h_source, src_ip, 0, REASON_BLACKLIST_HIT);
        }
        return XDP_DROP;
    }
    if (last_bl_ip == src_ip) {
        last_bl_ip = 0; // 30초 만료(UNBLOCK) 후 재차단 시 다시 1회 출력되도록 초기화
    }

    int src_is_lan = is_lan_ip(src_ip);
    int dst_is_lan = is_lan_ip(dst_ip);

    // [공통 Fast Path 2] 동일 Wi-Fi / LAN 내부 통신은 검사 생략 후 즉시 통과
    if (src_is_lan && dst_is_lan) {
        return XDP_PASS;
    }

    // 3. L4 헤더 파싱 (포트, 순수 ACK 여부, L5 Payload 길이 계산)
    __u16 src_port = 0, dst_port = 0;
    __u32 l4_hdr_len = 0;
    int is_pure_tcp_ack = 0;
    int is_tcp_syn_only = 0;

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + ip_hdr_len;
        if ((void *)(tcph + 1) > data_end) return XDP_PASS;
        l4_hdr_len = tcph->doff * 4;
        if (l4_hdr_len < sizeof(*tcph) || (void *)tcph + l4_hdr_len > data_end) return XDP_PASS;

        src_port = bpf_ntohs(tcph->source);
        dst_port = bpf_ntohs(tcph->dest);

        // 정상 TCP 수신 확인용 순수 ACK 판별 (Zero-Payload 오탐 방지)
        if (tcph->ack && !tcph->syn && !tcph->fin && !tcph->rst && !tcph->psh) {
            is_pure_tcp_ack = 1;
        }
        // 신규 연결 시도 SYN-Only 판별 (Inbound 공격 탐지용)
        if (tcph->syn && !tcph->ack) {
            is_tcp_syn_only = 1;
        }
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ip_hdr_len;
        if ((void *)(udph + 1) > data_end) return XDP_PASS;
        l4_hdr_len = sizeof(*udph);
        src_port = bpf_ntohs(udph->source);
        dst_port = bpf_ntohs(udph->dest);
    }

    __u32 hdr_total = sizeof(*eth) + ip_hdr_len + l4_hdr_len;
    __u32 payload_len = (total_pkt_len > hdr_total) ? (total_pkt_len - hdr_total) : 0;
    int is_zero_payload = (payload_len == 0 && !is_pure_tcp_ack) ? 1 : 0;

    /* =========================================================================
     * 방향 A: OUTBOUND 검사 (내부 IoT 기기 -> 외부 망)
     * ========================================================================= */
    if (src_is_lan && !dst_is_lan) {
        struct device_profile *prof = bpf_map_lookup_elem(&device_map, &src_ip);
        if (!prof) return XDP_PASS; // 미등록 일반 기기(PC/스마트폰) 통과

        struct flow_stats *st = update_stats(src_ip, now, total_pkt_len, is_zero_payload);
        if (!st) return XDP_PASS;

        // [Class A: 고대역폭 영상 기기 유출 방지]
        if (prof->dev_type == DEV_CLASS_A) {
            // 1. 비인가 포트/프로토콜 차단
            if (iph->protocol != prof->allowed_proto ||
               (src_port != prof->allowed_port && dst_port != prof->allowed_port)) {
                submit_event(0, eth->h_source, src_ip, src_port, REASON_PORT_MISMATCH);
                return XDP_DROP;
            }

            // 2. 해외/타 대역 IP 판별 (국내 3사 Trie에 없는 경우)
            int is_foreign = !is_domestic_ip(dst_ip);
            __u32 sessions = (prof->active_sessions > 0) ? prof->active_sessions : 1;
            __u64 dynamic_max_bps = prof->base_max_bps * sessions;
            __u64 cur_bps = st->byte_count * 8;

            // 복합 조건: 해외 IP로 향하면서 + (동적 BPS 초과 OR 기계적 IAT 고정)
            if (is_foreign) {
                if (cur_bps > dynamic_max_bps) {
                    submit_event(0, eth->h_source, src_ip, src_port, REASON_IAT_FIXED_LEAK);
                    return XDP_DROP;
                }
                if (st->stable_iat_cnt >= IAT_FIXED_LIMIT) {
                    submit_event(0, eth->h_source, src_ip, src_port, REASON_IAT_FIXED_LEAK);
                    return XDP_DROP;
                }
            }
        }
        // [Class B: 소형 IoT 센서 Mirai DDoS 방지]
        else if (prof->dev_type == DEV_CLASS_B) {
            // 1. 기본 PPS 초과 시 폭주 유형 세분화 (Zero-Payload Flood vs 일반 PPS 초과)
            if (st->pkt_count > prof->max_pps) {
                if (st->zero_pl_count > (prof->max_pps / 2)) {
                    submit_event(0, eth->h_source, src_ip, src_port, REASON_ZERO_PAYLOAD_FLOOD);
                } else {
                    submit_event(0, eth->h_source, src_ip, src_port, REASON_PPS_EXCEEDED);
                }
                return XDP_DROP;
            }
            // 2. PPS 상한 미만인 저속 은밀형 기계적 주기성 봇넷 스크립트 차단
            if (st->stable_iat_cnt >= IAT_FIXED_LIMIT) {
                submit_event(0, eth->h_source, src_ip, src_port, REASON_IAT_EXCEEDED);
                return XDP_DROP;
            }
        }
        return XDP_PASS;
    }

    /* =========================================================================
     * 방향 B: INBOUND 공격 방지 (외부 망 -> 내부 등록 IoT 기기)
     * ========================================================================= */
    if (!src_is_lan && dst_is_lan) {
        // 목적지가 보호 대상 IoT 기기인지 확인
        struct device_profile *target_prof = bpf_map_lookup_elem(&device_map, &dst_ip);
        if (!target_prof) return XDP_PASS;

        // 국내 3사 망이 아닌 해외/불특정 외부 망에서 접근할 때 정밀 감시
        if (!is_domestic_ip(src_ip)) {
            // 신규 연결 시도(TCP SYN) 또는 UDP 접근에 대해 외부 src_ip 기준 통계 추적
            int count_this_pkt = (iph->protocol == IPPROTO_UDP || is_tcp_syn_only) ? 1 : 0;
            if (count_this_pkt) {
                struct flow_stats *in_st = update_stats(src_ip, now, total_pkt_len, 0);
                if (in_st) {
                    // 1. 단시간(1초) 내 일정 횟수(예: 15회) 이상 반복 접속 시도
                    if (in_st->pkt_count > 15) {
                        submit_event(1, eth->h_source, src_ip, dst_port, REASON_INBOUND_SYN_FLOOD);
                        return XDP_DROP;
                    }
                    // 2. 기계적 주기성을 띤 포트 스캐닝/봇넷 접근
                    if (in_st->stable_iat_cnt >= IAT_FIXED_LIMIT) {
                        submit_event(1, eth->h_source, src_ip, dst_port, REASON_IAT_BOTNET_SCAN);
                        return XDP_DROP;
                    }
                }
            }
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";