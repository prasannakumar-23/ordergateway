// gateway_trace: runs a scripted session through the real Session + Gateway + MockExchange code with an in-memory
// transport and prints every message in both directions as JSON, with a state snapshot after each step. The
// replay page plays this back. Only the network is absent; nothing about the protocol logic is simulated.
#include "gateway.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

using namespace fix;
using namespace gw;

struct Cap : Transport { std::string out; void write(const char* d, size_t n) override { out.append(d, n); } void close() override { closed = true; } bool closed = false; };

static std::string esc(const std::string& s) {
    std::string r;
    for (char c : s) { if (c == SOH) r += '|'; else if (c == '"' || c == '\\') { r += '\\'; r += c; } else if ((unsigned char)c < 32) r += '?'; else r += c; }
    return r;
}
struct Trace {
    std::vector<std::string> ev; uint64_t t0 = 0;
    void add(const std::string& s) { ev.push_back(s); }
};

int main() {
    Cap cap; MockExchange ex; Limits lim; lim.burst = 6; lim.ratePerSec = 1; lim.maxQty = 10000;
    Gateway g(ex, 1, lim);
    SessionConfig cfg; uint64_t now = 1785000000000ULL;
    Session s(cfg, cap, g, now); g.bind(&s);
    for (const char* sym : {"AAA", "BBB"}) { int64_t px = sym[0] == 'A' ? 1000000 : 500000; ex.setReference(sym, px); g.risk().setReference(sym, px); }
    Trace tr; tr.t0 = now;

    auto snapshot = [&]() {
        std::string o = "\"state\":\"" + std::string(s.state() == Session::State::Active ? "active" : s.state() == Session::State::Closed ? "closed" : "await-logon") + "\",\"nextIn\":" + std::to_string(s.nextIn()) +
                        ",\"nextOut\":" + std::to_string(s.nextOut()) + ",\"orders\":[";
        bool f = true;
        std::vector<std::pair<std::string, const OrderState*>> v;
        for (auto& kv : g.orders()) v.push_back({kv.first, &kv.second});
        std::sort(v.begin(), v.end());
        for (auto& p : v) {
            const OrderState& os = *p.second;
            o += std::string(f ? "" : ",") + "{\"id\":\"" + p.first + "\",\"sym\":\"" + os.symbol + "\",\"side\":\"" + (os.side == '1' ? "B" : "S") + "\",\"qty\":" + std::to_string(os.qty) + ",\"cum\":" + std::to_string(os.cum) + ",\"leaves\":" + std::to_string(os.leaves) + ",\"status\":\"" + os.status + "\"}";
            f = false;
        }
        const SessionStats& st = s.stats(); const GatewayStats& gs = g.stats();
        o += "],\"stats\":{\"rx\":" + std::to_string(st.rx) + ",\"tx\":" + std::to_string(st.tx) + ",\"badChecksum\":" + std::to_string(st.badChecksum) + ",\"gaps\":" + std::to_string(st.gapsDetected) +
             ",\"resent\":" + std::to_string(st.resentMessages) + ",\"gapFills\":" + std::to_string(st.gapFills) + ",\"orders\":" + std::to_string(gs.orders) + ",\"accepted\":" + std::to_string(gs.accepted) +
             ",\"rejected\":" + std::to_string(gs.rejected) + ",\"fills\":" + std::to_string(gs.fills) + "}";
        return o;
    };
    auto flushOut = [&]() {  // emit everything the gateway wrote since the last call, one event per FIX message
        size_t off = 0; Message m;
        while (off < cap.out.size()) {
            auto r = parse(cap.out.data() + off, cap.out.size() - off, m);
            if (r.err != ParseError::Ok) break;
            tr.add("{\"k\":\"out\",\"ms\":" + std::to_string(now - tr.t0) + ",\"raw\":\"" + esc(cap.out.substr(off, r.consumed)) + "\"," + snapshot() + "}");
            off += r.consumed;
        }
        cap.out.clear();
    };
    auto note = [&](const std::string& text) { tr.add("{\"k\":\"note\",\"ms\":" + std::to_string(now - tr.t0) + ",\"text\":\"" + esc(text) + "\"," + snapshot() + "}"); };
    auto deliver = [&](const std::string& raw, uint64_t dtMs) {
        now += dtMs;
        s.onBytes(raw.data(), raw.size(), now);
    };
    auto sendIn = [&](const std::string& raw, uint64_t dtMs = 40) {
        now += dtMs;
        tr.add("{\"k\":\"in\",\"ms\":" + std::to_string(now - tr.t0) + ",\"raw\":\"" + esc(raw) + "\"," + snapshot() + "}");
        s.onBytes(raw.data(), raw.size(), now);
        flushOut();
    };
    auto tick = [&](uint64_t dtMs) { now += dtMs; s.onTick(now); flushOut(); };
    (void)deliver;

    Builder b;
    auto mk = [&](const char* type, uint64_t seq, auto fill, bool possDup = false, const char* orig = nullptr) {
        b.reset(); b.add(tag::MsgType, type).add(tag::SenderCompID, "ALPHA").add(tag::TargetCompID, "GATEWAY").add(tag::MsgSeqNum, seq);
        if (possDup) b.add(tag::PossDupFlag, "Y");
        char t[24]; formatTime(now, t); b.add(tag::SendingTime, std::string_view(t, 21));
        if (possDup && orig) b.add(tag::OrigSendingTime, orig);
        fill(b); return std::string(b.finish());
    };
    auto newOrder = [&](uint64_t seq, const char* id, const char* sym, const char* side, uint64_t q, const char* px, bool pd = false) {
        return mk("D", seq, [&](Builder& x) { x.add(tag::ClOrdID, id).add(tag::Symbol, sym).add(tag::Side, side).add(tag::OrderQty, q).add(tag::OrdType, "2").add(tag::Price, px); }, pd, pd ? "20260101-00:00:00.000" : nullptr);
    };
    auto cancel = [&](uint64_t seq, const char* orig, const char* id) { return mk("F", seq, [&](Builder& x) { x.add(tag::OrigClOrdID, orig).add(tag::ClOrdID, id).add(tag::Symbol, "AAA").add(tag::Side, "1"); }); };
    auto empty = [](Builder&) {};
    uint64_t q = 0;  // client's next outbound sequence number

    note("Reference prices: AAA 100.00, BBB 50.00. Limits: max quantity 10,000, price within 5% of reference, 6-order burst then 1 order per second.");
    sendIn(mk("A", ++q, [](Builder& x) { x.add(tag::EncryptMethod, "0").add(tag::HeartBtInt, "5"); }), 0);
    note("Session is active. Next expected inbound sequence is 2.");
    sendIn(newOrder(++q, "O1", "AAA", "1", 100, "100.5"));
    note("A buy limit above the reference crosses: the venue acknowledges, then fills at the reference price 100.");
    sendIn(newOrder(++q, "O2", "AAA", "1", 50000, "100"));
    note("Quantity 50,000 is over the 10,000 limit. The order is rejected here and never reaches the venue.");
    sendIn(newOrder(++q, "O3", "AAA", "1", 100, "150"));
    note("Price 150 is 50% away from the 100 reference, outside the 5% band.");
    sendIn(newOrder(++q, "O4", "ZZZ", "1", 10, "10"));
    sendIn(newOrder(++q, "O5", "AAA", "1", 400, "99"));
    note("Limit 99 is below the market, so it rests. Nothing fills.");
    sendIn(newOrder(++q, "O6", "AAA", "1", 400, "101"));
    note("Quantity 400 crossing the market fills half now (partial fill) and leaves 200 resting.");
    sendIn(newOrder(++q, "O6", "AAA", "1", 10, "100"));
    note("ClOrdID O6 was already used on this session: rejected as a duplicate.");
    {   // corrupted checksum
        std::string bad = newOrder(q + 1, "OX", "AAA", "1", 10, "100");
        bad[bad.size() - 3] = (bad[bad.size() - 3] == '9') ? '0' : (char)(bad[bad.size() - 3] + 1);
        sendIn(bad);
        note("The checksum does not match, so the message is discarded without a reply. The session stays up and the sequence number is not consumed.");
    }
    sendIn(cancel(++q, "O5", "C1"));
    note("Cancel of the resting order O5 succeeds.");
    sendIn(cancel(++q, "O5", "C2"));
    note("Cancelling it again is too late: the venue answers with an OrderCancelReject.");
    {
        std::vector<VenueEvent> evs; ex.setReference("AAA", 985000, &evs); g.risk().setReference("AAA", 985000);
        g.onVenueEvents(evs); flushOut();
        note("The market moves to 98.50. The remaining 200 of O6 (buy limit 101) now fills at 98.50 without any client message.");
    }
    // sequence gap from the client's side: skip one sequence number
    {
        const uint64_t lost = ++q;                       // this message is "lost" on the wire
        std::string lostMsg = newOrder(lost, "L1", "BBB", "1", 20, "50");
        note("The client sends an order with sequence " + std::to_string(lost) + ", but it is lost in the network.");
        sendIn(newOrder(++q, "L2", "BBB", "1", 30, "50"));
        note("Sequence " + std::to_string(q) + " arrives while " + std::to_string(lost) + " is expected. The gateway does not process it and asks for a resend from " + std::to_string(lost) + ".");
        sendIn(newOrder(lost, "L1", "BBB", "1", 20, "50", true));
        sendIn(newOrder(q, "L2", "BBB", "1", 30, "50", true));
        note("The client replays both with PossDupFlag=Y. Each is processed exactly once and in order.");
        sendIn(newOrder(lost, "L1", "BBB", "1", 20, "50", true));
        note("A stale replay of an old sequence number marked PossDup is ignored, not treated as an error.");
    }
    // client asks the gateway to replay what it sent
    sendIn(mk("2", ++q, [](Builder& x) { x.add(tag::BeginSeqNo, "1").add(tag::EndSeqNo, "6"); }));
    note("The client missed some gateway messages and asks for sequences 1 to 6. The gateway's Logon (1) becomes a SequenceReset-GapFill; the ExecutionReports are re-sent with PossDupFlag=Y and their original sending time.");
    // rate limit
    for (int i = 0; i < 5; ++i) sendIn(newOrder(++q, ("R" + std::to_string(i)).c_str(), "BBB", "2", 10, "50"), 10);
    note("Five orders in 50 ms. The token bucket held a few tokens, so the first ones pass and the rest are rejected as rate limited.");
    // heartbeats
    tick(5100);
    note("Five seconds with nothing sent: the gateway sends a Heartbeat so the peer knows it is alive.");
    tick(1100);
    note("Nothing heard from the client for over 6 seconds (1.2 x the interval): the gateway sends a TestRequest.");
    sendIn(mk("0", ++q, [](Builder& x) { x.add(tag::TestReqID, "TEST"); }), 200);
    note("The client answers with a Heartbeat carrying the same TestReqID. The connection stays up.");
    // too-low sequence
    const uint64_t expectNow = s.nextIn();
    sendIn(newOrder(5, "STALE", "AAA", "1", 10, "100"), 300);
    note("A message with sequence 5 and no PossDupFlag, when " + std::to_string(expectNow) + " is expected: the gateway will not risk processing an order twice, so it sends Logout and closes the connection.");
    (void)empty;

    std::printf("{\"events\":[");
    for (size_t i = 0; i < tr.ev.size(); ++i) std::printf("%s%s", i ? "," : "", tr.ev[i].c_str());
    std::printf("]}\n");
    return 0;
}
