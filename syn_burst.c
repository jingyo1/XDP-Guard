#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(554)
    };
    inet_pton(AF_INET, "192.168.1.10", &dst.sin_addr);

    for (int i = 0; i < 25; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            // 블로킹 없이 SYN 패킷만 즉시 발사 후 소켓 닫기
            struct linger sl = {1, 0};
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
            fcntl(fd, 4, 2048); // O_NONBLOCK
            connect(fd, (struct sockaddr *)&dst, sizeof(dst));
            close(fd);
        }
        // IAT 주기성(Reason 7)을 회피하기 위해 대기 시간을 크게 변화시킴 (1ms <-> 45ms 교차)
        usleep((i % 2 == 0) ? 1000 : 45000);
    }
    return 0;
}
