// gateway_server [--port 9878] [--console]
// Accepts FIX 4.2 sessions. Symbols: AAA 100.00, BBB 50.00, CCC 250.00.
// With --console, type "move AAA 101.5" to move a reference price (fills resting orders that now cross).
#include "server.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <iostream>
#include <thread>

static std::atomic<bool> g_stop{false};
int main(int argc, char** argv) {
    uint16_t port = 9878; bool console = false;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--port") && i + 1 < argc) port = (uint16_t)std::atoi(argv[++i]);
        else if (!std::strcmp(argv[i], "--console")) console = true;
    }
    std::signal(SIGINT, [](int) { g_stop = true; });
    std::signal(SIGPIPE, SIG_IGN);
    fix::SessionConfig cfg;
    gw::TcpServer srv(port, cfg, gw::Limits{}, {{"AAA", 1000000}, {"BBB", 500000}, {"CCC", 2500000}});
    if (!srv.ok()) { std::perror("listen"); return 1; }
    std::printf("gateway listening on port %u (FIX.4.2, SenderCompID=%s)\n", srv.port(), cfg.selfId.c_str());
    std::thread in;
    if (console) in = std::thread([&] {
        std::string cmd, sym; double px;
        while (!g_stop && std::cin >> cmd) { if (cmd == "move" && std::cin >> sym >> px) srv.queueMove(sym, (int64_t)(px * fix::kPriceScale + 0.5)); }
    });
    srv.run(g_stop);
    if (in.joinable()) in.detach();
    return 0;
}
