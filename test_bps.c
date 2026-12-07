#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in src = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.10", &src.sin_addr);
    bind(fd, (struct sockaddr *)&src, sizeof(src));

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(554)
    };
    inet_pton(AF_INET, "203.0.113.50", &dst.sin_addr);
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("connect");
        return 1;
    }

    char buf[1400];
    memset(buf, 'A', sizeof(buf));

    // 8패킷 연속 발사(~0ms 간격) 후 25ms 대기를 반복 -> IAT 10회 연속 조건 회피 + 1Mbps 즉시 초과
    for (int burst = 0; burst < 20; burst++) {
        for (int p = 0; p < 8; p++) {
            if (send(fd, buf, sizeof(buf), 0) <= 0) goto done;
        }
        usleep(25000);
    }

done:
    close(fd);
    return 0;
}
