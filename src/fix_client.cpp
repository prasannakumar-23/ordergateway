// fix_client [--port 9878]: connects, runs a scripted session and prints every message in both directions.
#include "fix.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <chrono>
#include <unistd.h>

static void show(const char* dir, const char* d, size_t n) {
    std::printf("%s ", dir);
    for (size_t i = 0; i < n; ++i) std::putchar(d[i] == fix::SOH ? '|' : d[i]);
    std::putchar('\n');
}
int main(int argc, char** argv) {
    int port = 9878;
    for (int i = 1; i < argc; ++i) if (!std::strcmp(argv[i], "--port") && i + 1 < argc) port = std::atoi(argv[++i]);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (sockaddr*)&a, sizeof a) < 0) { std::perror("connect"); return 1; }
    uint64_t seq = 0;
    fix::Builder b;
    auto send = [&](const char* type, auto fill) {
        b.reset(); b.add(35, type).add(49, "CLIENT1").add(56, "GATEWAY").add(34, ++seq).add(52, "20260101-00:00:00.000");
        fill(b); auto v = b.finish(); show("->", v.data(), v.size()); ::send(fd, v.data(), v.size(), 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        char buf[8192]; ssize_t n;
        timeval tv{0, 100000}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        while ((n = recv(fd, buf, sizeof buf, 0)) > 0) { size_t off = 0; fix::Message m; while (off < (size_t)n) { auto r = fix::parse(buf + off, (size_t)n - off, m); if (r.err != fix::ParseError::Ok) { show("<-", buf + off, (size_t)n - off); break; } show("<-", buf + off, r.consumed); off += r.consumed; } }
    };
    auto order = [&](const char* id, const char* sym, const char* side, uint64_t q, const char* px) {
        send("D", [&](fix::Builder& x) { x.add(11, id).add(55, sym).add(54, side).add(38, q).add(40, "2").add(44, px); });
    };
    send("A", [](fix::Builder& x) { x.add(98, "0").add(108, "30"); });
    order("O1", "AAA", "1", 100, "100.5");      // crosses the 100.00 reference: fills
    order("O2", "AAA", "1", 50000, "100.5");    // above the quantity limit: rejected
    order("O3", "AAA", "1", 100, "150");        // 50% above reference: price band reject
    order("O4", "AAA", "1", 400, "99");         // below the market: rests
    send("F", [](fix::Builder& x) { x.add(41, "O4").add(11, "C1").add(55, "AAA").add(54, "1"); });  // cancel it
    send("F", [](fix::Builder& x) { x.add(41, "O4").add(11, "C2").add(55, "AAA").add(54, "1"); });  // cancel again: too late
    send("5", [](fix::Builder& x) { x.add(58, "bye"); });
    ::close(fd);
}
