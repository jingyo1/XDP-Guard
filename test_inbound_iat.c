#include <arpa/inet.h>
#include <stdint.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void wait_until_ns(uint64_t target) {
    uint64_t cur = now_ns();
    if (target > cur + 5000000ULL) {
        usleep((target - cur - 3000000ULL) / 1000);
    }
    while (now_ns() < target) {}
}

int main(void) {
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(554)
    };
    inet_pton(AF_INET, "192.168.1.10", &dst.sin_addr);

    uint64_t t = now_ns();
    for (int i = 0; i < 30; i++) {
        t += 100000000ULL; // 정밀 100ms 간격 (10 PPS -> SYN Flood 기준 15 PPS 미만 유지)
        wait_until_ns(t);
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd >= 0) {
            connect(fd, (struct sockaddr *)&dst, sizeof(dst));
            close(fd);
        }
    }
    return 0;
}
