// Dependency-free tests. `make asan` / `make tsan` build them with sanitizers.
#include "gateway.h"
#include "server.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <new>
#include <csignal>
#include <thread>

#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
// ---- allocation counter (used by the zero-allocation test) ---------------------------------------------------------------
static std::atomic<uint64_t> g_allocs{0};
void* operator new(size_t n) { g_allocs.fetch_add(1, std::memory_order_relaxed); if (void* p = std::malloc(n ? n : 1)) return p; throw std::bad_alloc(); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }

static int g_fail = 0, g_checks = 0;
#define CHECK(c) do { ++g_checks; if (!(c)) { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

using namespace fix;
using namespace gw;

// ---- helpers -------------------------------------------------------------------------------------------------------------
struct Cap : Transport {
    std::string out; bool closed = false;
    void write(const char* d, size_t n) override { out.append(d, n); }
    void close() override { closed = true; }
    std::vector<std::string> take() {  // split captured bytes into messages
        std::vector<std::string> v; size_t off = 0; Message m;
        while (off < out.size()) { auto r = parse(out.data() + off, out.size() - off, m); if (r.err != ParseError::Ok) break; v.emplace_back(out.substr(off, r.consumed)); off += r.consumed; }
        out.clear(); return v;
    }
};
static std::string field(const std::string& raw, int t) {
    Message m; if (parse(raw.data(), raw.size(), m).err != ParseError::Ok) return "<bad>";
    return std::string(m.get(t));
}
static std::string show(const std::string& s) { std::string r = s; for (auto& c : r) if (c == SOH) c = '|'; return r; }

static std::string mk(const char* type, uint64_t seq, const std::function<void(Builder&)>& f = nullptr, const char* from = "CLI", const char* to = "GATEWAY") {
    static Builder b; b.reset();
    b.add(tag::MsgType, type).add(tag::SenderCompID, from).add(tag::TargetCompID, to).add(tag::MsgSeqNum, seq).add(tag::SendingTime, "20260101-00:00:00.000");
    if (f) f(b);
    return std::string(b.finish());
}
static std::string logon(uint64_t seq = 1, const char* hb = "30") { return mk("A", seq, [&](Builder& b) { b.add(tag::EncryptMethod, "0").add(tag::HeartBtInt, hb); }); }
static std::string order(uint64_t seq, const char* id, uint64_t q, const char* px, const char* side = "1", const char* sym = "AAA") {
    return mk("D", seq, [&](Builder& b) { b.add(tag::ClOrdID, id).add(tag::Symbol, sym).add(tag::Side, side).add(tag::OrderQty, q).add(tag::OrdType, "2").add(tag::Price, px); });
}
static std::string cancelReq(uint64_t seq, const char* orig, const char* id) {
    return mk("F", seq, [&](Builder& b) { b.add(tag::OrigClOrdID, orig).add(tag::ClOrdID, id).add(tag::Symbol, "AAA").add(tag::Side, "1"); });
}

struct Rig {
    Cap cap; MockExchange ex; Gateway g; Session s; uint64_t now = 1700000000000ULL;
    explicit Rig(Limits l = {}, SessionConfig c = {}) : g(ex, 1, l), s(c, cap, g, 1700000000000ULL) {
        g.bind(&s); ex.setReference("AAA", 1000000); ex.setReference("BBB", 500000);
        g.risk().setReference("AAA", 1000000); g.risk().setReference("BBB", 500000);
    }
    void send(const std::string& m, uint64_t dt = 1) { now += dt; s.onBytes(m.data(), m.size(), now); }
    void tick(uint64_t dt) { now += dt; s.onTick(now); }
    std::vector<std::string> rx() { return cap.take(); }
};

// ---- FIX wire layer ------------------------------------------------------------------------------------------------------
static void testRoundTripAndFraming() {
    std::string m = order(7, "ID1", 250, "101.25");
    Message pm; auto r = parse(m.data(), m.size(), pm);
    CHECK(r.err == ParseError::Ok && r.consumed == m.size());
    CHECK(pm.get(tag::ClOrdID) == "ID1" && pm.get(tag::OrderQty) == "250" && pm.get(tag::Price) == "101.25" && pm.get(tag::MsgSeqNum) == "7");
    for (size_t k = 0; k < m.size(); ++k) CHECK(parse(m.data(), k, pm).err == ParseError::Incomplete);  // every strict prefix needs more bytes
    std::string two = m + logon(8);
    r = parse(two.data(), two.size(), pm); CHECK(r.err == ParseError::Ok && r.consumed == m.size());
    r = parse(two.data() + r.consumed, two.size() - r.consumed, pm); CHECK(r.err == ParseError::Ok && pm.get(tag::MsgType) == "A");
}
static void testParseErrors() {
    Message pm;
    std::string m = order(1, "X", 10, "1");
    std::string a = m; a[a.size() - 3] = (a[a.size() - 3] == '9' ? '0' : a[a.size() - 3] + 1);
    CHECK(parse(a.data(), a.size(), pm).err == ParseError::BadChecksum);
    std::string b = m; b[b.find("9=") + 2] += 1;  // BodyLength off by something
    auto rb = parse(b.data(), b.size(), pm).err; CHECK(rb == ParseError::BadLength || rb == ParseError::Incomplete);
    std::string c = m; c[2] = 'Q';
    CHECK(parse(c.data(), c.size(), pm).err == ParseError::BadBegin);
    std::string huge = "8=FIX.4.2\x01" "9=99999\x01"; CHECK(parse(huge.data(), huge.size(), pm).err == ParseError::BadLength);
    std::string zero = "8=FIX.4.2\x01" "9=0\x01"; CHECK(parse(zero.data(), zero.size(), pm).err == ParseError::BadLength);
    std::string junk = "hello world"; CHECK(parse(junk.data(), junk.size(), pm).err == ParseError::BadBegin);
    // empty value / missing '=' with a correct length and checksum
    auto wrap = [](const std::string& body) { Builder x; x.reset(); std::string head = "8=FIX.4.2\x01" "9=" + std::to_string(body.size()) + "\x01"; std::string all = head + body; unsigned s = 0; for (unsigned char ch : all) s += ch; char ck[16]; std::snprintf(ck, sizeof ck, "10=%03u\x01", s & 255u); return all + ck; };
    std::string e1 = wrap(std::string("35=A\x01" "49=\x01")); CHECK(parse(e1.data(), e1.size(), pm).err == ParseError::Malformed);
    std::string e2 = wrap(std::string("35=A\x01" "49CLI\x01")); CHECK(parse(e2.data(), e2.size(), pm).err == ParseError::Malformed);
    std::string e3 = wrap(std::string("49=X\x01" "35=A\x01")); CHECK(parse(e3.data(), e3.size(), pm).err == ParseError::Malformed);  // 35 must be third
    std::string many = "35=A\x01"; for (int i = 0; i < 70; ++i) many += std::to_string(1000 + i) + "=v\x01";
    std::string e4 = wrap(many); CHECK(parse(e4.data(), e4.size(), pm).err == ParseError::TooManyFields);
    std::string ok = wrap(std::string("35=A\x01" "49=X\x01")); CHECK(parse(ok.data(), ok.size(), pm).err == ParseError::Ok);  // the helper itself is sound
}
static void testFuzzRegressions() {
    Message pm;
    // found by the fuzzer: a literal '|' instead of SOH made the checksum field overlap another field's value
    std::string a = std::string("8=FIX.4.2\x01" "9=63\x01" "35=0\x01" "49=CLI\x01" "56=EWAY\x01" "34=20\x01" "52=202601:00.000\x01" "10=201-00:00:00.000|10=146\x01");
    CHECK(parse(a.data(), a.size(), pm).err != ParseError::Ok);
    // tags 8, 9 and 10 may not appear inside the body
    auto wrapOk = [](const std::string& body) { std::string all = "8=FIX.4.2\x01" "9=" + std::to_string(body.size()) + "\x01" + body; unsigned s = 0; for (unsigned char ch : all) s += ch; char ck[16]; std::snprintf(ck, sizeof ck, "10=%03u\x01", s & 255u); return all + ck; };
    std::string b = wrapOk(std::string("35=0\x01" "10=123\x01")); CHECK(parse(b.data(), b.size(), pm).err == ParseError::Malformed);
    std::string c = wrapOk(std::string("35=0\x01" "9=5\x01")); CHECK(parse(c.data(), c.size(), pm).err == ParseError::Malformed);
    // found by the fuzzer: TestRequest without TestReqID made the session echo an empty field (an invalid message)
    Rig r; r.send(logon()); r.rx();
    r.send(mk("1", 2));
    auto v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "3" && r.s.state() == Session::State::Active);
    Builder bb; bb.reset(); bb.add(35, "0").add(112, std::string_view());
    CHECK(!bb.ok() && bb.finish().empty());   // builder refuses to emit an empty-valued field
}
static void testSingleByteCorruptionAlwaysDetected() {
    Message pm;
    for (const std::string& m : {order(5, "ABC", 100, "99.5"), logon(1), mk("8", 3, [](Builder& b) { b.add(tag::Text, "hello"); })}) {
        for (size_t i = 0; i < m.size(); ++i)
            for (int bit = 0; bit < 8; ++bit) {
                std::string x = m; x[i] = (char)(x[i] ^ (1 << bit));
                CHECK(parse(x.data(), x.size(), pm).err != ParseError::Ok);
            }
    }
}
static void testNumbers() {
    int64_t p = 0;
    CHECK(parsePrice("100", p) && p == 1000000);
    CHECK(parsePrice("100.5", p) && p == 1005000);
    CHECK(parsePrice("0.0001", p) && p == 1);
    CHECK(parsePrice("12.3400", p) && p == 123400);
    for (const char* bad : {"", ".5", "1.", "1.23456", "-1", "1e3", "abc", "1.2.3", "1234567890"}) CHECK(!parsePrice(bad, p));
    Builder b; b.reset(); b.addPrice(44, 1005000).addPrice(45, 1000000).addPrice(46, 1).addPrice(47, 123400);
    std::string s = show(std::string(b.finish())); CHECK(s.find("44=100.5|45=100|46=0.0001|47=12.34|") != std::string::npos);
    uint64_t u = 0; CHECK(parseU64("18446744073709551", u)); CHECK(!parseU64("", u)); CHECK(!parseU64("12a", u)); CHECK(!parseU64("99999999999999999999", u));
    char t[24]; formatTime(1700000000000ULL, t); CHECK(std::string(t, 21) == "20231114-22:13:20.000");
    formatTime(951782400123ULL, t); CHECK(std::string(t, 21) == "20000229-00:00:00.123");  // leap day
}
static void testParseAndBuildDoNotAllocate() {
    std::string m = order(9, "ABCDEFGH", 300, "55.5");
    Message pm; Builder b;
    uint64_t sink = 0;
    const uint64_t before = g_allocs.load();
    for (int i = 0; i < 100000; ++i) {
        if (parse(m.data(), m.size(), pm).err == ParseError::Ok) sink += pm.count;
        b.reset(); b.add(35, "D").add(34, (uint64_t)i).addPrice(44, 555000).add(11, "ABC"); sink += b.finish().size();
    }
    CHECK(g_allocs.load() == before);
    CHECK(sink > 0);
}

// ---- risk ----------------------------------------------------------------------------------------------------------------
static void testRisk() {
    Limits l; l.maxQty = 1000; l.maxNotional = 50000LL * kPriceScale; l.bandBps = 500; l.ratePerSec = 10; l.burst = 3; l.maxOpen = 2;
    RiskEngine r(l); r.setReference("AAA", 1000000);
    OrderRequest o{"A1", "AAA", '1', '2', 100, 1000000};
    CHECK(r.check(o, 1000) == Reject::Ok); r.clOrdIdUsed("A1");
    CHECK(r.check(o, 1000) == Reject::DuplicateClOrdID);
    OrderRequest u{"U", "ZZZ", '1', '2', 1, 1000000}; CHECK(r.check(u, 1000) == Reject::UnknownSymbol);
    OrderRequest z{"Z", "AAA", '1', '2', 0, 1000000}; CHECK(r.check(z, 1000) == Reject::QtyZero);
    OrderRequest q{"Q", "AAA", '1', '2', 1001, 1000000}; CHECK(r.check(q, 1000) == Reject::QtyTooLarge);
    OrderRequest np{"NP", "AAA", '1', '2', 10, 0}; CHECK(r.check(np, 1000) == Reject::BadPrice);
    OrderRequest hi{"H", "AAA", '1', '2', 10, 1050001}; CHECK(r.check(hi, 1000) == Reject::PriceBand);   // 5.0001% above
    OrderRequest edge{"E", "AAA", '1', '2', 10, 1050000}; CHECK(r.check(edge, 1000) == Reject::Ok);        // exactly 5% is allowed
    OrderRequest lo{"L", "AAA", '2', '2', 10, 949999}; CHECK(r.check(lo, 1000) == Reject::PriceBand);
    OrderRequest big{"B", "AAA", '1', '1', 600, 0}; CHECK(r.check(big, 1000) == Reject::NotionalTooLarge);  // market: 600 x 100 = 60,000 > 50,000
    // token bucket: burst 3, edge consumed 1 and first ok consumed 1 -> 1 token left, then empty, then refills at 10/s
    OrderRequest t1{"T1", "AAA", '1', '2', 1, 1000000}; CHECK(r.check(t1, 1000) == Reject::Ok);
    OrderRequest t2{"T2", "AAA", '1', '2', 1, 1000000}; CHECK(r.check(t2, 1000) == Reject::RateLimit);
    CHECK(r.check(t2, 1150) == Reject::Ok);  // 150 ms at 10/s = 1.5 tokens
    r.orderOpened(); r.orderOpened();
    OrderRequest t3{"T3", "AAA", '1', '2', 1, 1000000}; CHECK(r.check(t3, 5000) == Reject::TooManyOpen);
    r.orderClosed(); CHECK(r.check(t3, 5000) == Reject::Ok);
}
static void testMockExchange() {
    MockExchange ex; ex.setReference("AAA", 1000000);
    std::vector<VenueEvent> v;
    ex.submit(1, "A", "AAA", '1', '2', 100, 1010000, v);                       // crossing buy: ack + fill at reference
    CHECK(v.size() == 2 && v[0].kind == VenueEvent::Ack && v[1].kind == VenueEvent::Fill && v[1].lastPx == 1000000 && v[1].lastQty == 100);
    v.clear(); ex.submit(1, "B", "AAA", '1', '2', 400, 1010000, v);             // >=200: half now, half rests
    CHECK(v.size() == 2 && v[1].kind == VenueEvent::PartialFill && v[1].lastQty == 200 && v[1].leaves == 200);
    v.clear(); ex.submit(1, "C", "AAA", '1', '2', 50, 990000, v);               // below market: rests
    CHECK(v.size() == 1 && v[0].kind == VenueEvent::Ack);
    v.clear(); ex.submit(2, "C", "AAA", '2', '1', 10, 0, v);                    // same id, other owner, market sell: independent
    CHECK(v.size() == 2 && v[1].kind == VenueEvent::Fill);
    v.clear(); ex.cancel(1, "C", v); CHECK(v.size() == 1 && v[0].kind == VenueEvent::Canceled);
    v.clear(); ex.cancel(1, "C", v); CHECK(v[0].kind == VenueEvent::CancelReject && v[0].cxlRejReason == 0);   // already canceled: too late
    v.clear(); ex.cancel(1, "NOPE", v); CHECK(v[0].kind == VenueEvent::CancelReject && v[0].cxlRejReason == 1);
    v.clear(); ex.submit(1, "D", "AAA", '1', '2', 10, 990000, v);
    v.clear(); ex.setReference("AAA", 985000, &v);                              // market falls to the limit: D fills in full at 98.5, B's remainder too
    int fills = 0; for (auto& e : v) if (e.kind == VenueEvent::Fill) ++fills;
    CHECK(fills == 2);
}

// ---- session -------------------------------------------------------------------------------------------------------------
static void testLogon() {
    Rig r; r.send(logon());
    auto v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "A" && field(v[0], tag::MsgSeqNum) == "1" && field(v[0], tag::TargetCompID) == "CLI");
    CHECK(r.s.state() == Session::State::Active && r.s.nextIn() == 2);
    { Rig x; x.send(order(1, "O", 1, "100")); CHECK(x.s.state() == Session::State::Closed && x.cap.closed); }                    // first message must be Logon
    { Rig x; x.send(logon(2)); CHECK(x.s.state() == Session::State::Closed); }                                                   // seq must be 1
    { Rig x; x.send(logon(1, "0")); CHECK(x.s.state() == Session::State::Closed); }                                              // heartbeat interval below minimum
    { Rig x; x.send(mk("A", 1, [](Builder& b) { b.add(tag::EncryptMethod, "1").add(tag::HeartBtInt, "30"); })); CHECK(x.s.state() == Session::State::Closed); }
    { SessionConfig c; c.allowedPeers = {"OTHER"}; Rig x({}, c); x.send(logon()); CHECK(x.s.state() == Session::State::Closed); }  // not in allow-list
    { Rig x; x.send(mk("A", 1, [](Builder& b) { b.add(tag::EncryptMethod, "0").add(tag::HeartBtInt, "30"); }, "CLI", "WRONG")); CHECK(x.s.state() == Session::State::Closed); }
    { Rig x; x.tick(5001); CHECK(x.s.state() == Session::State::Closed); }                                                        // never logged on
}
static void testSequenceRules() {
    Rig r; r.send(logon()); r.rx();
    r.send(order(2, "O1", 10, "100")); r.rx();
    CHECK(r.s.nextIn() == 3);
    // too low without PossDup: logout and disconnect, order not processed twice
    r.send(order(2, "O1B", 10, "100"));
    auto v = r.rx(); CHECK(!v.empty() && field(v.back(), tag::MsgType) == "5" && field(v.back(), tag::Text).find("too low") != std::string::npos);
    CHECK(r.s.state() == Session::State::Closed);
    CHECK(r.g.orders().count("O1B") == 0);

    Rig q; q.send(logon()); q.rx();
    q.send(order(3, "G3", 10, "100"));                 // seq 2 missing: gap
    v = q.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "2" && field(v[0], tag::BeginSeqNo) == "2" && field(v[0], tag::EndSeqNo) == "0");
    CHECK(q.g.orders().empty() && q.s.nextIn() == 2 && q.s.stats().gapsDetected == 1);
    q.send(order(4, "G4", 10, "100")); CHECK(q.rx().empty());   // still gapped: no second ResendRequest, message dropped
    auto pd = [](Builder& b) { (void)b; };
    (void)pd;
    q.send(mk("D", 2, [](Builder& b) { b.add(tag::ClOrdID, "G2").add(tag::Symbol, "AAA").add(tag::Side, "1").add(tag::OrderQty, 5ULL).add(tag::OrdType, "2").add(tag::Price, "99"); }));
    q.rx(); CHECK(q.g.orders().count("G2") == 1 && q.s.nextIn() == 3);
    // the peer replays 3 and 4 with PossDup: processed once each
    auto replay = [&](uint64_t seq, const char* id) { return mk("D", seq, [&](Builder& b) { b.add(tag::PossDupFlag, "Y").add(tag::ClOrdID, id).add(tag::Symbol, "AAA").add(tag::Side, "1").add(tag::OrderQty, 10ULL).add(tag::OrdType, "2").add(tag::Price, "100"); }); };
    // header order matters not; PossDupFlag may appear anywhere after 35
    q.send(replay(3, "G3")); q.send(replay(4, "G4"));
    CHECK(q.g.orders().count("G3") == 1 && q.g.orders().count("G4") == 1 && q.s.nextIn() == 5);
    q.rx();
    q.send(replay(3, "G3-again"));                     // a stale replay with PossDup is ignored, not a protocol error
    CHECK(q.s.state() == Session::State::Active && q.s.stats().dupsIgnored == 1 && q.g.orders().count("G3-again") == 0);
}
static void testServeResend() {
    Rig r; r.send(logon()); r.rx();
    r.send(order(2, "O1", 100, "100.5"));  // ack + fill: gateway seqs 2,3
    r.send(order(3, "O2", 50000, "100")); // reject: gateway seq 4
    r.rx();
    r.send(mk("2", 4, [](Builder& b) { b.add(tag::BeginSeqNo, "1").add(tag::EndSeqNo, "0"); }));
    auto v = r.rx();
    // expect: GapFill over seq 1 (the Logon), then 2,3,4 as PossDup application messages
    CHECK(v.size() == 4);
    if (v.size() == 4) {
        CHECK(field(v[0], tag::MsgType) == "4" && field(v[0], tag::GapFillFlag) == "Y" && field(v[0], tag::NewSeqNo) == "2" && field(v[0], tag::MsgSeqNum) == "1" && field(v[0], tag::PossDupFlag) == "Y");
        for (int i = 1; i < 4; ++i) {
            CHECK(field(v[i], tag::MsgType) == "8" && field(v[i], tag::PossDupFlag) == "Y" && field(v[i], tag::MsgSeqNum) == std::to_string(i + 1) && !field(v[i], tag::OrigSendingTime).empty());
        }
        CHECK(field(v[3], tag::OrdStatus) == "8" && field(v[3], tag::ClOrdID) == "O2" && field(v[3], tag::Text) == "order quantity exceeds limit");  // content preserved
    }
    CHECK(r.s.nextOut() == 5);  // replays did not consume sequence numbers
    r.send(mk("2", 5, [](Builder& b) { b.add(tag::BeginSeqNo, "4").add(tag::EndSeqNo, "4"); }));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgSeqNum) == "4");
}
static void testResendEndingInAdminMessages() {
    Rig r; r.send(logon(1, "10")); r.rx();
    r.send(order(2, "O1", 10, "99")); r.rx();                         // gateway seq 2 (ack)
    r.tick(10001); r.rx();                                            // gateway seq 3 is a Heartbeat (administrative)
    r.send(mk("2", 3, [](Builder& b) { b.add(tag::BeginSeqNo, "2").add(tag::EndSeqNo, "3"); }));
    auto v = r.rx();
    CHECK(v.size() == 2);
    if (v.size() == 2) {
        CHECK(field(v[0], tag::MsgType) == "8" && field(v[0], tag::MsgSeqNum) == "2");
        CHECK(field(v[1], tag::MsgType) == "4" && field(v[1], tag::MsgSeqNum) == "3" && field(v[1], tag::NewSeqNo) == "4" && field(v[1], tag::GapFillFlag) == "Y");   // the gap covers 3 and ends at 4
    }
    r.send(mk("2", 4, [](Builder& b) { b.add(tag::BeginSeqNo, "1").add(tag::EndSeqNo, "1"); }));   // only the Logon
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "4" && field(v[0], tag::MsgSeqNum) == "1" && field(v[0], tag::NewSeqNo) == "2");
}
static void testGapFillAndReset() {
    Rig r; r.send(logon()); r.rx();
    r.send(mk("4", 2, [](Builder& b) { b.add(tag::GapFillFlag, "Y").add(tag::NewSeqNo, "10"); }));
    CHECK(r.s.nextIn() == 10 && r.s.state() == Session::State::Active);
    r.send(mk("4", 10, [](Builder& b) { b.add(tag::GapFillFlag, "Y").add(tag::NewSeqNo, "5"); }));   // may not go backwards
    auto v = r.rx(); CHECK(!v.empty() && field(v[0], tag::MsgType) == "3");
    r.send(mk("4", 99, [](Builder& b) { b.add(tag::NewSeqNo, "50"); }));  // Reset mode ignores its own MsgSeqNum
    CHECK(r.s.nextIn() == 50);
}
static void testHeartbeats() {
    Rig r; r.send(logon(1, "10")); r.rx();
    r.tick(9999); CHECK(r.rx().empty());
    r.tick(2); auto v = r.rx(); CHECK(v.size() >= 1 && field(v[0], tag::MsgType) == "0");   // we have sent nothing for 10 s
    r.tick(2000); v = r.rx(); CHECK(!v.empty() && field(v.back(), tag::MsgType) == "1");    // peer silent for 12 s: TestRequest
    r.send(mk("0", 2, [](Builder& b) { b.add(tag::TestReqID, "TEST"); })); r.rx();
    CHECK(r.s.state() == Session::State::Active);
    r.send(mk("1", 3, [](Builder& b) { b.add(tag::TestReqID, "PING"); }));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "0" && field(v[0], tag::TestReqID) == "PING");
    Rig d; d.send(logon(1, "10")); d.rx();
    d.tick(12000); d.rx(); d.tick(8001);                                                     // TestRequest unanswered for 2 x interval
    CHECK(d.s.state() == Session::State::Closed);
}
static void testBadInputOnTheWire() {
    Rig r; r.send(logon()); r.rx();
    std::string bad = order(2, "O1", 10, "100"); bad[bad.size() - 3] ^= 1;     // corrupt checksum: skipped, session continues
    r.send(bad); CHECK(r.s.state() == Session::State::Active && r.s.stats().badChecksum == 1 && r.s.nextIn() == 2);
    r.send(order(2, "O1", 10, "100")); CHECK(r.g.orders().count("O1") == 1);
    std::string m = order(3, "O2", 10, "100");                                  // byte-at-a-time delivery reassembles correctly
    for (char c : m) r.send(std::string(1, c), 0);
    CHECK(r.g.orders().count("O2") == 1 && r.s.nextIn() == 4);
    r.send(mk("Z", 4)); auto v = r.rx(); CHECK(!v.empty() && field(v.back(), tag::MsgType) == "3");   // unknown MsgType: session Reject
    CHECK(r.s.state() == Session::State::Active);
    r.send(std::string("garbage garbage garbage")); CHECK(r.s.state() == Session::State::Closed);       // framing lost: drop
    Rig w; w.send(logon()); w.rx(); w.send(mk("0", 2, nullptr, "INTRUDER")); CHECK(w.s.state() == Session::State::Closed);
}

// ---- gateway -------------------------------------------------------------------------------------------------------------
static void testGatewayLifecycle() {
    Limits l; l.maxOpen = 3;
    Rig r(l); r.send(logon()); r.rx();
    uint64_t seq = 2;
    r.send(order(seq++, "F1", 100, "100.5"));                                      // crossing: ack + full fill at 100
    auto v = r.rx(); CHECK(v.size() == 2 && field(v[0], tag::ExecType) == "0" && field(v[1], tag::ExecType) == "2" && field(v[1], tag::LastPx) == "100" && field(v[1], tag::AvgPx) == "100" && field(v[1], tag::LeavesQty) == "0");
    r.send(order(seq++, "P1", 400, "101"));                                         // partial: 200 now
    v = r.rx(); CHECK(v.size() == 2 && field(v[1], tag::ExecType) == "1" && field(v[1], tag::OrdStatus) == "1" && field(v[1], tag::CumQty) == "200" && field(v[1], tag::LeavesQty) == "200");
    r.send(order(seq++, "R1", 10, "99"));                                           // resting
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::ExecType) == "0");
    r.send(order(seq++, "R1", 10, "99"));                                           // duplicate ClOrdID
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::ExecType) == "8" && field(v[0], tag::OrdRejReason) == "6");
    r.send(order(seq++, "R2", 10, "99", "1", "ZZZ"));                               // unknown symbol
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::OrdRejReason) == "1");
    r.send(order(seq++, "R3", 10, "99"));                                           // third open order is allowed, a fourth is not (P1 rest + R1 + R3)
    r.rx();
    r.send(order(seq++, "R4", 10, "99"));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::ExecType) == "8" && field(v[0], tag::Text) == "too many open orders");
    r.send(cancelReq(seq++, "R1", "C1"));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::ExecType) == "4" && field(v[0], tag::OrigClOrdID) == "R1" && field(v[0], tag::ClOrdID) == "C1");
    r.send(cancelReq(seq++, "R1", "C2"));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "9" && field(v[0], tag::CxlRejReason) == "0");
    r.send(cancelReq(seq++, "NOPE", "C3"));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::MsgType) == "9" && field(v[0], tag::CxlRejReason) == "1");
    r.send(mk("D", seq++, [](Builder& b) { b.add(tag::ClOrdID, "BAD1").add(tag::Symbol, "AAA").add(tag::Side, "9").add(tag::OrderQty, 5ULL).add(tag::OrdType, "2").add(tag::Price, "1"); }));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::ExecType) == "8" && field(v[0], tag::Text) == "invalid Side");
    r.send(mk("D", seq++, [](Builder& b) { b.add(tag::ClOrdID, "BAD2").add(tag::Symbol, "AAA").add(tag::Side, "1").add(tag::OrderQty, 5ULL).add(tag::OrdType, "2"); }));
    v = r.rx(); CHECK(v.size() == 1 && field(v[0], tag::Text) == "invalid Price");
    // market move fills the resting order R3 (limit 99) when the reference falls to 98
    std::vector<VenueEvent> evs; r.ex.setReference("AAA", 980000, &evs); r.g.onVenueEvents(evs);
    v = r.rx(); bool filled = false; for (auto& m : v) if (field(m, tag::ClOrdID) == "R3" && field(m, tag::ExecType) == "2" && field(m, tag::LastPx) == "98") filled = true;
    CHECK(filled);
    CHECK(r.g.stats().orders >= 8 && r.g.stats().rejected >= 5);
}

// ---- TCP end to end ---------------------------------------------------------------------------------------------------------
static int connectTo(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (sockaddr*)&a, sizeof a) < 0) { ::close(fd); return -1; }
    timeval tv{0, 300000}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}
static std::string readAvail(int fd, int ms = 400) {
    std::string s; char b[4096]; auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < end) { ssize_t n = recv(fd, b, sizeof b, 0); if (n > 0) s.append(b, (size_t)n); else if (n == 0) break; }
    return s;
}
static std::vector<std::string> split(const std::string& s) { Cap c; c.out = s; return c.take(); }
static void testTcpEndToEnd() {
    std::signal(SIGPIPE, SIG_IGN);
    TcpServer srv(0, {}, {}, {{"AAA", 1000000}});
    CHECK(srv.ok());
    if (!srv.ok()) return;
    std::atomic<bool> stop{false};
    std::thread t([&] { srv.run(stop); });
    int a = connectTo(srv.port()), b = connectTo(srv.port());
    CHECK(a >= 0 && b >= 0);
    auto sendAll = [](int fd, const std::string& m) { ::send(fd, m.data(), m.size(), 0); };
    sendAll(a, mk("A", 1, [](Builder& x) { x.add(tag::EncryptMethod, "0").add(tag::HeartBtInt, "30"); }, "A1"));
    sendAll(b, mk("A", 1, [](Builder& x) { x.add(tag::EncryptMethod, "0").add(tag::HeartBtInt, "30"); }, "B1"));
    CHECK(split(readAvail(a, 300)).size() == 1 && split(readAvail(b, 300)).size() == 1);
    sendAll(a, mk("D", 2, [](Builder& x) { x.add(tag::ClOrdID, "SAME").add(tag::Symbol, "AAA").add(tag::Side, "1").add(tag::OrderQty, 10ULL).add(tag::OrdType, "2").add(tag::Price, "101"); }, "A1"));
    sendAll(b, mk("D", 2, [](Builder& x) { x.add(tag::ClOrdID, "SAME").add(tag::Symbol, "AAA").add(tag::Side, "2").add(tag::OrderQty, 10ULL).add(tag::OrdType, "2").add(tag::Price, "99"); }, "B1"));
    auto ra = split(readAvail(a, 400)), rb = split(readAvail(b, 400));      // same ClOrdID on two sessions must not collide
    CHECK(ra.size() == 2 && rb.size() == 2 && field(ra[1], tag::ExecType) == "2" && field(rb[1], tag::ExecType) == "2");
    // many orders in one TCP write, in order
    std::string burst; for (int i = 0; i < 50; ++i) burst += mk("D", 3 + (uint64_t)i, [&](Builder& x) { x.add(tag::ClOrdID, ("B" + std::to_string(i)).c_str()).add(tag::Symbol, "AAA").add(tag::Side, "1").add(tag::OrderQty, 1ULL).add(tag::OrdType, "2").add(tag::Price, "101"); }, "A1");
    sendAll(a, burst);
    auto rr = split(readAvail(a, 600));
    CHECK(rr.size() >= 20);   // token bucket (burst 20) lets the first ones through and rejects the rest, but every one is answered
    uint64_t prev = 3; bool ordered = true; for (auto& m : rr) { uint64_t s = std::strtoull(field(m, tag::MsgSeqNum).c_str(), nullptr, 10); if (s != prev + 1) ordered = false; prev = s; }
    CHECK(ordered);
    // abusive client: garbage then close; server must keep serving others
    int c = connectTo(srv.port()); ::send(c, "GET / HTTP/1.1\r\n\r\n", 18, 0); ::close(c);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    sendAll(b, mk("1", 3, [](Builder& x) { x.add(tag::TestReqID, "HI"); }, "B1"));
    auto hb = split(readAvail(b, 300)); CHECK(hb.size() == 1 && field(hb[0], tag::TestReqID) == "HI");
    sendAll(a, mk("5", 3 + 50, nullptr, "A1")); readAvail(a, 200);
    ::close(a); ::close(b);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(srv.connections() <= 1);
    stop = true; t.join();
}

int main() {
    testRoundTripAndFraming(); testParseErrors(); testFuzzRegressions(); testSingleByteCorruptionAlwaysDetected(); testNumbers(); testParseAndBuildDoNotAllocate();
    testRisk(); testMockExchange();
    testLogon(); testSequenceRules(); testServeResend(); testResendEndingInAdminMessages(); testGapFillAndReset(); testHeartbeats(); testBadInputOnTheWire();
    testGatewayLifecycle(); testTcpEndToEnd();
    std::printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
