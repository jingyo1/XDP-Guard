#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in src = { .sin_family = AF_INET };
    inet_pton(AF_INET, "192.168.1.20", &src.sin_addr);
    bind(fd, (struct sockaddr *)&src, sizeof(src));

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(8888)
    };
    inet_pton(AF_INET, "203.0.113.50", &dst.sin_addr);

    char payload[32] = "sensor_flood_data";
    // 0ms와 22ms를 교차하여 IAT 주기성(Reason 3)을 회피하면서 0.66초 만에 60 PPS 달성
    for (int i = 0; i < 60; i++) {
        sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&dst, sizeof(dst));
        if (i % 2 == 1) usleep(22000);
    }
    close(fd);
    return 0;
}
