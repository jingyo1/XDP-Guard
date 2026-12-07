#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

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

    // 1ms <-> 26ms 교차로 IAT 오차(25ms > 20ms)를 회피하면서 ~74 PPS로 0바이트 60개 전송
    for (int i = 0; i < 60; i++) {
        sendto(fd, "", 0, 0, (struct sockaddr *)&dst, sizeof(dst));
        usleep((i % 2 == 0) ? 1000 : 26000);
    }
    close(fd);
    return 0;
}
