#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

int main() {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(554)
    };
    bind(s, (struct sockaddr *)&addr, sizeof(addr));
    listen(s, 16);

    char buf[4096];
    while (1) {
        int c = accept(s, NULL, NULL);
        if (c >= 0) {
            while (recv(c, buf, sizeof(buf), 0) > 0);
            close(c);
        }
    }
    return 0;
}
