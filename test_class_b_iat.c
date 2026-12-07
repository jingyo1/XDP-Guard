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
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    struct sockaddr_in src = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.20", &src.sin_addr);
    bind(fd, (struct sockaddr *)&src, sizeof(src));

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(80)
    };
    inet_pton(AF_INET, "203.0.113.50", &dst.sin_addr);

    uint64_t t = now_ns();
    for (int i = 0; i < 30; i++) {
        t += 100000000ULL; // 정밀 100ms 간격 (10 PPS)
        wait_until_ns(t);
        sendto(fd, "bot", 3, 0, (struct sockaddr *)&dst, sizeof(dst));
    }
    close(fd);
    return 0;
}
