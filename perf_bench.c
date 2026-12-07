#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static int make_tcp_listener(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(port)
    };
    bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    listen(fd, 16);
    return fd;
}

// 1. 외부 서버 모드 (TCP 554, TCP 9000, UDP 8888 수신)
static int run_server(void) {
    int l554 = make_tcp_listener(554);
    int l9000 = make_tcp_listener(9000);
    int u8888 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in uaddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(8888)
    };
    bind(u8888, (struct sockaddr *)&uaddr, sizeof(uaddr));

    int clients[32];
    for (int i = 0; i < 32; i++) clients[i] = -1;
    char buf[8192];

    while (1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(l554, &rfds);
        FD_SET(l9000, &rfds);
        FD_SET(u8888, &rfds);
        int maxfd = (l9000 > u8888) ? l9000 : u8888;
        if (l554 > maxfd) maxfd = l554;

        for (int i = 0; i < 32; i++) {
            if (clients[i] >= 0) {
                FD_SET(clients[i], &rfds);
                if (clients[i] > maxfd) maxfd = clients[i];
            }
        }

        if (select(maxfd + 1, &rfds, NULL, NULL, NULL) < 0) continue;

        int listeners[2] = { l554, l9000 };
        for (int k = 0; k < 2; k++) {
            if (FD_ISSET(listeners[k], &rfds)) {
                int c = accept(listeners[k], NULL, NULL);
                if (c >= 0) {
                    int placed = 0;
                    for (int i = 0; i < 32; i++) {
                        if (clients[i] < 0) { clients[i] = c; placed = 1; break; }
                    }
                    if (!placed) close(c);
                }
            }
        }
        if (FD_ISSET(u8888, &rfds)) {
            recvfrom(u8888, buf, sizeof(buf), 0, NULL, NULL);
        }
        for (int i = 0; i < 32; i++) {
            if (clients[i] >= 0 && FD_ISSET(clients[i], &rfds)) {
                ssize_t n = recv(clients[i], buf, sizeof(buf), 0);
                if (n <= 0) { close(clients[i]); clients[i] = -1; }
            }
        }
    }
    return 0;
}

// 2. IoT Class A + Class B 정상 백그라운드 트래픽 동시 생성
static int run_iot_bg(int duration_sec) {
    int fd_a = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in src_a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.10", &src_a.sin_addr);
    bind(fd_a, (struct sockaddr *)&src_a, sizeof(src_a));

    struct sockaddr_in dst_a = { .sin_family = AF_INET, .sin_port = htons(554) };
    inet_pton(AF_INET, "203.0.113.50", &dst_a.sin_addr);
    if (connect(fd_a, (struct sockaddr *)&dst_a, sizeof(dst_a)) < 0) {
        perror("Class A connect");
        return 1;
    }

    int fd_b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in src_b = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.20", &src_b.sin_addr);
    bind(fd_b, (struct sockaddr *)&src_b, sizeof(src_b));

    struct sockaddr_in dst_b = { .sin_family = AF_INET, .sin_port = htons(8888) };
    inet_pton(AF_INET, "203.0.113.50", &dst_b.sin_addr);

    char buf_a[1000];
    char buf_b[64];
    memset(buf_a, 'V', sizeof(buf_a));
    memset(buf_b, 'S', sizeof(buf_b));

    uint64_t end_t = now_ns() + (uint64_t)duration_sec * 1000000000ULL;
    uint64_t next_a = now_ns();
    uint64_t next_b = now_ns();
    int toggle_a = 0, toggle_b = 0;

    while (now_ns() < end_t) {
        uint64_t cur = now_ns();
        if (cur >= next_a) {
            if (send(fd_a, buf_a, sizeof(buf_a), 0) < 0) break;
            // 8ms <-> 32ms 교차 (평균 20ms = ~400Kbps, IAT 오차 24ms로 정상 스트림 유지)
            next_a = cur + (toggle_a ? 32000000ULL : 8000000ULL);
            toggle_a ^= 1;
        }
        if (cur >= next_b) {
            sendto(fd_b, buf_b, sizeof(buf_b), 0, (struct sockaddr *)&dst_b, sizeof(dst_b));
            // 80ms <-> 130ms 교차 (평균 105ms = ~9.5 PPS, IAT 오차 50ms로 정상 센서 유지)
            next_b = cur + (toggle_b ? 130000000ULL : 80000000ULL);
            toggle_b ^= 1;
        }
        usleep(1000);
    }
    close(fd_a);
    close(fd_b);
    return 0;
}

// 3. 일반 기기(스마트폰) 대용량 트래픽 처리량 측정
static int run_phone(int duration_sec) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in src = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.30", &src.sin_addr);
    bind(fd, (struct sockaddr *)&src, sizeof(src));

    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(9000) };
    inet_pton(AF_INET, "203.0.113.50", &dst.sin_addr);
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("Phone connect");
        return 1;
    }

    char buf[1460];
    memset(buf, 'D', sizeof(buf));
    uint64_t start_t = now_ns();
    uint64_t end_t = start_t + (uint64_t)duration_sec * 1000000000ULL;
    uint64_t total_bytes = 0;

    while (now_ns() < end_t) {
        ssize_t n = send(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        total_bytes += (uint64_t)n;
    }
    close(fd);

    double elapsed = (double)(now_ns() - start_t) / 1e9;
    double mbps = ((double)total_bytes * 8.0) / (elapsed * 1e6);
    printf("[Smartphone] Duration: %.2fs | Transferred: %.2f MB | Throughput: %.2f Mbps\n",
           elapsed, (double)total_bytes / (1024.0 * 1024.0), mbps);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "server") == 0) return run_server();
    if (strcmp(argv[1], "iot_bg") == 0) return run_iot_bg(argc > 2 ? atoi(argv[2]) : 10);
    if (strcmp(argv[1], "phone") == 0) return run_phone(argc > 2 ? atoi(argv[2]) : 10);
    return 1;
}
