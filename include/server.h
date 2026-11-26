#pragma once
// Single-threaded poll() TCP server: one Session + Gateway per connection, one shared MockExchange.
// Non-blocking sockets with a per-connection output buffer; a ~100 ms tick drives heartbeats and timeouts.
// Portable across Linux and macOS (poll, not epoll).
#include "gateway.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace gw {

inline uint64_t wallMs() {
    return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

class TcpServer {
public:
    TcpServer(uint16_t port, fix::SessionConfig cfg, Limits lim, std::vector<std::pair<std::string, int64_t>> symbols)
        : cfg_(std::move(cfg)), lim_(lim), symbols_(std::move(symbols)) {
        for (auto& s : symbols_) venue_.setReference(s.first, s.second);
        lfd_ = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1; setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY); a.sin_port = htons(port);
        if (bind(lfd_, (sockaddr*)&a, sizeof a) < 0 || listen(lfd_, 16) < 0) { ::close(lfd_); lfd_ = -1; return; }
        socklen_t l = sizeof a; getsockname(lfd_, (sockaddr*)&a, &l); port_ = ntohs(a.sin_port);
        fcntl(lfd_, F_SETFL, fcntl(lfd_, F_GETFL) | O_NONBLOCK);
    }
    ~TcpServer() { if (lfd_ >= 0) ::close(lfd_); for (auto& c : conns_) if (c->fd >= 0) ::close(c->fd); }
    bool ok() const { return lfd_ >= 0; }
    uint16_t port() const { return port_; }

    // Thread-safe request to move a symbol's reference price; applied on the server thread.
    void queueMove(const std::string& sym, int64_t px) { std::lock_guard<std::mutex> g(mu_); moves_.emplace_back(sym, px); }

    void run(std::atomic<bool>& stop) {
        while (!stop.load()) pollOnce(100);
    }

    void pollOnce(int timeoutMs) {
        std::vector<pollfd> fds;
        fds.push_back({lfd_, POLLIN, 0});
        for (auto& c : conns_) fds.push_back({c->fd, (short)(POLLIN | (c->outbuf.empty() ? 0 : POLLOUT)), 0});
        poll(fds.data(), (nfds_t)fds.size(), timeoutMs);
        const uint64_t now = wallMs();
        const size_t polled = fds.size() - 1;  // connections accepted below are not in fds yet
        if (fds[0].revents & POLLIN) acceptAll(now);
        for (size_t i = 0; i < polled; ++i) {
            Conn& c = *conns_[i];
            const short re = fds[i + 1].revents;
            if (re & POLLOUT) flush(c);
            if (re & (POLLIN | POLLHUP | POLLERR)) readFrom(c, now);
        }
        applyMoves();
        for (auto& c : conns_) { c->session->onTick(now); flush(*c); }
        for (size_t i = 0; i < conns_.size();) {
            Conn& c = *conns_[i];
            if (c.session->state() == fix::Session::State::Closed && c.outbuf.empty()) { ::close(c.fd); c.fd = -1; conns_.erase(conns_.begin() + (long)i); }
            else ++i;
        }
        connCount_.store(conns_.size());
    }
    size_t connections() const { return connCount_.load(); }  // safe to call from another thread

private:
    struct Conn : fix::Transport {
        int fd = -1; std::string outbuf; bool wantClose = false;
        std::unique_ptr<Gateway> gateway; std::unique_ptr<fix::Session> session;
        void write(const char* d, size_t n) override { outbuf.append(d, n); }
        void close() override { wantClose = true; }
    };
    void acceptAll(uint64_t now) {
        for (;;) {
            int fd = accept(lfd_, nullptr, nullptr);
            if (fd < 0) return;
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
            int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
            auto c = std::make_unique<Conn>();
            c->fd = fd;
            const int id = ++nextId_;
            c->gateway = std::make_unique<Gateway>(venue_, id, lim_);
            for (auto& s : symbols_) c->gateway->risk().setReference(s.first, s.second);
            c->session = std::make_unique<fix::Session>(cfg_, *c, *c->gateway, now);
            c->gateway->bind(c->session.get());
            ids_.push_back(id);
            conns_.push_back(std::move(c));
        }
    }
    void readFrom(Conn& c, uint64_t now) {
        char buf[4096];
        for (;;) {
            ssize_t n = recv(c.fd, buf, sizeof buf, 0);
            if (n > 0) { c.session->onBytes(buf, (size_t)n, now); continue; }
            if (n == 0) { if (c.session->state() != fix::Session::State::Closed) { c.session->logout("connection closed"); } c.wantClose = true; return; }
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == EINTR) continue;
            c.wantClose = true; return;
        }
    }
    void flush(Conn& c) {
#ifdef MSG_NOSIGNAL
        const int fl = MSG_NOSIGNAL;
#else
        const int fl = 0;
#endif
        while (!c.outbuf.empty()) {
            ssize_t n = send(c.fd, c.outbuf.data(), c.outbuf.size(), fl);
            if (n > 0) { c.outbuf.erase(0, (size_t)n); continue; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
            if (n < 0 && errno == EINTR) continue;
            c.outbuf.clear(); c.wantClose = true; return;
        }
        if (c.wantClose) c.session->logout("closing");  // no-op if already Closed
    }
    void applyMoves() {
        std::vector<std::pair<std::string, int64_t>> m;
        { std::lock_guard<std::mutex> g(mu_); m.swap(moves_); }
        for (auto& mv : m) {
            std::vector<VenueEvent> evs;
            venue_.setReference(mv.first, mv.second, &evs);
            for (auto& c : conns_) { c->gateway->risk().setReference(mv.first, mv.second); if (c->session->state() == fix::Session::State::Active) c->gateway->onVenueEvents(evs); }
        }
    }

    fix::SessionConfig cfg_;
    Limits lim_;
    std::vector<std::pair<std::string, int64_t>> symbols_;
    MockExchange venue_;
    int lfd_ = -1; uint16_t port_ = 0; int nextId_ = 0;
    std::vector<int> ids_;
    std::atomic<size_t> connCount_{0};
    std::vector<std::unique_ptr<Conn>> conns_;
    std::mutex mu_;
    std::vector<std::pair<std::string, int64_t>> moves_;
};

}  // namespace gw
