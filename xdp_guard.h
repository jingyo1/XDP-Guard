#ifndef __XDP_GUARD_H
#define __XDP_GUARD_H

#include <linux/types.h>

#define DEV_CLASS_A 1 // 고대역폭/단일목적 (IP 카메라 등)
#define DEV_CLASS_B 2 // 소형 IoT 센서 (온습도, 도어락 등)

// 차단 사유 (RingBuffer 전송용)
enum drop_reason {
    REASON_BLACKLIST_HIT      = 1,
    REASON_PORT_MISMATCH      = 2,
    REASON_IAT_EXCEEDED       = 3,//Class B
    REASON_IAT_FIXED_LEAK     = 4, // Class A 기계적 IAT 일정 유출
    REASON_PPS_EXCEEDED       = 5,
    REASON_ZERO_PAYLOAD_FLOOD = 6, // Class B Zero-Payload 폭주
    REASON_IAT_BOTNET_SCAN    = 7, // Inbound 기계적 주기성
    REASON_INBOUND_SYN_FLOOD  = 8, // Inbound 단시간 다중 접속 시도
};

// LPM Trie 키 구조체 (국내 3사 CIDR 조회용)
struct lpm_key {
    __u32 prefixlen;
    __u32 ip; // Network Byte Order
};

// IoT 기기 프로필 (Key: 내부 기기 IPv4 또는 MAC - 본 코드에서는 IP 기반 통합 예시)
struct device_profile {
    __u8  dev_type;       // DEV_CLASS_A 또는 DEV_CLASS_B
    __u8  allowed_proto;  // IPPROTO_TCP, IPPROTO_UDP 등
    __u16 allowed_port;   // 허용 포트 (예: 554)
    __u64 base_max_bps;   // 기본 BPS 상한 (Class A)
    __u32 max_pps;        // 기본 PPS 상한 (Class B)
    __u32 active_sessions;// 동적 임계치 곱셈용 활성 외부 세션 수 (N)
};

// 통합 트래픽 & IAT 상태 구조체 (Outbound 기기별 / Inbound 외부 IP별 공용)
struct flow_stats {
    __u64 window_start_ns; // 측정 윈도우 시작 시각 (1초 단위)
    __u64 last_pkt_ns;     // 직전 패킷 도착 시각
    __u64 prev_delta_ns;   // 직전 패킷 간격 (IAT)
    __u32 stable_iat_cnt;  // 기계적 일정 간격 연속 횟수
    __u32 pkt_count;       // 윈도우 내 패킷 수 (PPS / SYN 카운트)
    __u64 byte_count;      // 윈도우 내 누적 바이트 (BPS)
    __u32 zero_pl_count;   // Zero-Payload 패킷 수 (순수 ACK 제외)
};

// RingBuffer 이벤트 구조체 (유저스페이스 블랙리스트 등록 요청용)
struct drop_event {
    __u8  is_inbound;      // 1: 외부 IP 차단, 0: 내부 기기 격리
    __u8  mac[6];          // 내부 기기 MAC
    __u32 target_ip;       // 차단 대상 IP (Outbound: 내부기기 IP, Inbound: 외부공격자 IP)
    __u16 port;
    __u8  reason;
};

#endif