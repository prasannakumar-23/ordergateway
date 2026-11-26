// Deterministic mutation fuzzer (no libFuzzer needed). Build with sanitizers: `make fuzz-asan`.
//   fuzz parse   <iterations> [seed]   raw parser against mutated and random bytes
//   fuzz session <iterations> [seed]   whole stack (session + gateway + venue) fed mutated streams
// Parser invariants checked: never reads outside the buffer (ASan), Ok implies the frame is exactly what the length says,
// checksum recomputes, header order holds, every field view lies inside the buffer.
// Session invariants: every byte the stack emits parses as a valid FIX message, non-replay outbound sequence numbers
// are strictly consecutive, inbound expected sequence never moves backwards, risk's open-order count equals the
// number of open orders the gateway tracks.
#include "gateway.h"

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace fix;
using namespace gw;

struct Rng { uint64_t s; explicit Rng(uint64_t x) : s(x ? x : 88172645463325252ULL) {} uint64_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; } uint64_t below(uint64_t n) { return next() % n; } };

static std::string mk(const char* type, uint64_t seq, const std::string& body) {
    Builder b; b.reset();
    b.add(35, type).add(49, "CLI").add(56, "GATEWAY").add(34, seq).add(52, "20260101-00:00:00.000");
    std::string s(b.finish());
    // splice extra body fields in by rebuilding: simpler to build again with a prebuilt body string
    Builder c; c.reset(); c.add(35, type).add(49, "CLI").add(56, "GATEWAY").add(34, seq).add(52, "20260101-00:00:00.000");
    size_t p = 0;
    while (p < body.size()) { size_t e = body.find('|', p); if (e == std::string::npos) e = body.size(); std::string kv = body.substr(p, e - p); size_t eq = kv.find('='); if (eq != std::string::npos) c.add(std::atoi(kv.substr(0, eq).c_str()), std::string_view(kv).substr(eq + 1)); p = e + 1; }
    (void)s;
    return std::string(c.finish());
}
static std::string randomValidMessage(Rng& r, uint64_t seq) {
    static const char* syms[] = {"AAA", "BBB", "ZZZ"};
    switch (r.below(8)) {
        case 0: case 1: case 2: return mk("D", seq, "11=ID" + std::to_string(r.below(40)) + "|55=" + syms[r.below(3)] + "|54=" + std::to_string(1 + r.below(2)) + "|38=" + std::to_string(r.below(1200)) + "|40=2|44=" + std::to_string(90 + r.below(20)) + "." + std::to_string(r.below(100)));
        case 3: return mk("D", seq, "11=M" + std::to_string(r.below(40)) + "|55=AAA|54=1|38=" + std::to_string(1 + r.below(500)) + "|40=1");
        case 4: return mk("F", seq, "41=ID" + std::to_string(r.below(40)) + "|11=C" + std::to_string(seq) + "|55=AAA|54=1");
        case 5: return mk("0", seq, "");
        case 6: return mk("1", seq, "112=T");
        default: return mk("2", seq, "7=" + std::to_string(1 + r.below(5)) + "|16=0");
    }
}
static void mutate(Rng& r, std::string& m) {
    const int n = 1 + (int)r.below(3);
    for (int i = 0; i < n; ++i) {
        if (m.empty()) { m.push_back((char)r.below(256)); continue; }
        switch (r.below(9)) {
            case 0: m[r.below(m.size())] ^= (char)(1u << r.below(8)); break;
            case 1: m[r.below(m.size())] = (char)r.below(256); break;
            case 2: m.insert(m.begin() + (long)r.below(m.size() + 1), (char)r.below(256)); break;
            case 3: m.erase(r.below(m.size()), 1 + r.below(4)); break;
            case 4: m.resize(r.below(m.size() + 1)); break;
            case 5: m.insert(r.below(m.size() + 1), m.substr(r.below(m.size()), r.below(20))); break;   // duplicate a chunk
            case 6: { size_t p = m.find(SOH, r.below(m.size())); if (p != std::string::npos) m[p] = '|'; break; }
            case 7: { size_t p = m.find('=', r.below(m.size())); if (p != std::string::npos) m.erase(p, 1); break; }
            default: { size_t p = m.find("9="); if (p != std::string::npos && p + 2 < m.size()) m[p + 2] = (char)('0' + r.below(10)); }
        }
    }
}

// Recompute BodyLength and CheckSum so a mutated body still passes framing and reaches the field parser.
static void fixup(std::string& m) {
    size_t p9 = m.find("9=");
    if (p9 == std::string::npos) return;
    size_t soh = m.find(SOH, p9);
    size_t t10 = m.rfind("10=");
    if (soh == std::string::npos || t10 == std::string::npos || t10 < soh) return;
    std::string head = m.substr(0, p9) + "9=" + std::to_string(t10 - soh - 1) + std::string(1, SOH);
    std::string all = head + m.substr(soh + 1, t10 - soh - 1);
    unsigned sum = 0; for (unsigned char c : all) sum += c;
    char ck[16]; std::snprintf(ck, sizeof ck, "10=%03u", sum & 255u);
    m = all + ck + std::string(1, SOH);
}

static int fuzzParse(uint64_t iters, uint64_t seed) {
    Rng r(seed); Message m; uint64_t ok = 0, other = 0, bad = 0;
    for (uint64_t i = 0; i < iters; ++i) {
        std::string s;
        if (r.below(10) == 0) { s.resize(r.below(120)); for (auto& c : s) c = (char)r.below(256); }
        else { s = randomValidMessage(r, 1 + r.below(100)); mutate(r, s); if (r.below(2)) fixup(s); }
        // pad with trailing bytes sometimes, so consumed < len gets exercised
        if (r.below(4) == 0) s += "tail";
        auto res = parse(s.data(), s.size(), m);
        if (res.err == ParseError::Ok) {
            ++ok;
            bool good = res.consumed <= s.size() && res.consumed >= 20 && m.count >= 4 && m.fields[0].tag == 8 && m.fields[1].tag == 9 && m.fields[2].tag == 35 && m.fields[m.count - 1].tag == 10;
            unsigned sum = 0; for (size_t k = 0; good && k + 7 < res.consumed; ++k) sum += (unsigned char)s[k];
            unsigned want = 0; if (good) { std::string_view cs = m.fields[m.count - 1].value; if (cs.size() != 3) good = false; else want = (unsigned)((cs[0] - '0') * 100 + (cs[1] - '0') * 10 + (cs[2] - '0')); }
            if (good && (sum & 255u) != want) good = false;
            for (int k = 0; good && k < m.count; ++k) { const char* p = m.fields[k].value.data(); if (p < s.data() || p + m.fields[k].value.size() > s.data() + s.size() || m.fields[k].value.empty()) good = false; }
            if (!good) { ++bad; std::printf("INVARIANT BROKEN on accepted message: %s\n", s.c_str()); if (bad > 3) return 1; }
        } else ++other;
    }
    std::printf("parse fuzz: %llu iterations, %llu accepted, %llu rejected, %llu invariant violations\n", (unsigned long long)iters, (unsigned long long)ok, (unsigned long long)other, (unsigned long long)bad);
    return bad ? 1 : 0;
}

struct Cap : Transport { std::string out; bool closed = false; void write(const char* d, size_t n) override { out.append(d, n); } void close() override { closed = true; } };

static bool g_verbose = false;
static void dump(const char* dir, const std::string& x) { if (!g_verbose) return; std::printf("%s ", dir); if (dir[0] == '-') { for (unsigned char c : x) std::printf("%02x", c); std::putchar('\n'); return; } for (char c : x) { if (c == SOH) std::putchar('|'); else if (c >= 32 && c < 127) std::putchar(c); else std::printf("\\x%02x", (unsigned char)c); } std::putchar('\n'); }
static int fuzzSession(uint64_t iters, uint64_t seed, uint64_t start) {
    uint64_t violations = 0, msgsOut = 0, closedRuns = 0;
    for (uint64_t it = start; it < start + iters; ++it) {
        Rng r(seed * 1000003 + it);
        Cap cap; MockExchange ex; Limits lim; lim.maxOpen = 5; lim.burst = 30; Gateway g(ex, 1, lim);
        SessionConfig cfg; uint64_t now = 1700000000000ULL;
        Session s(cfg, cap, g, now); g.bind(&s);
        for (const char* sym : {"AAA", "BBB"}) { ex.setReference(sym, sym[0] == 'A' ? 1000000 : 500000); g.risk().setReference(sym, sym[0] == 'A' ? 1000000 : 500000); }
        uint64_t seq = 1, lastIn = 1, lastOut = 0;
        std::string stream = mk("A", 1, "98=0|108=" + std::string(r.below(10) ? "30" : "x"));
        dump("->", stream); s.onBytes(stream.data(), stream.size(), now);
        const int steps = 1 + (int)r.below(40);
        for (int k = 0; k < steps && s.state() != Session::State::Closed; ++k) {
            ++seq; if (r.below(12) == 0) seq += r.below(5); if (r.below(40) == 0 && seq > 2) seq -= 1 + r.below(2);
            std::string m = randomValidMessage(r, seq);
            if (r.below(4) == 0) { mutate(r, m); if (r.below(2)) fixup(m); }
            now += 1 + r.below(2000);
            // deliver in random chunks
            dump("->", m);
            for (size_t p = 0; p < m.size() && s.state() != Session::State::Closed;) { size_t c = 1 + r.below(m.size() - p); s.onBytes(m.data() + p, c, now); p += c; }
            if (r.below(6) == 0) { now += r.below(40000); s.onTick(now); }
            if (s.nextIn() < lastIn) { ++violations; std::printf("inbound sequence moved backwards\n"); }
            lastIn = s.nextIn();
            // outbound: everything parses, non-replay sequence numbers are consecutive
            size_t off = 0; Message pm;
            while (off < cap.out.size()) {
                auto res = parse(cap.out.data() + off, cap.out.size() - off, pm);
                if (res.err != ParseError::Ok) { ++violations; std::printf("session emitted an invalid message\n"); break; }
                ++msgsOut;
                if (pm.get(tag::PossDupFlag) != "Y") { uint64_t sq = 0; parseU64(pm.get(tag::MsgSeqNum), sq); if (sq != lastOut + 1) { ++violations; std::printf("outbound seq %llu after %llu\n", (unsigned long long)sq, (unsigned long long)lastOut); } lastOut = sq; }
                off += res.consumed;
            }
            dump("<-", cap.out);
            cap.out.clear();
            uint32_t open = 0; for (auto& kv : g.orders()) if (kv.second.open) ++open;
            if (open != g.risk().open()) { ++violations; std::printf("risk open count %u != tracked %u\n", g.risk().open(), open); }
            if (violations) { std::printf("violation in iteration %llu (rerun: fuzz session 1 %llu 1 %llu)\n", (unsigned long long)it, (unsigned long long)seed, (unsigned long long)it); return 1; }
        }
        if (s.state() == Session::State::Closed) ++closedRuns;
    }
    std::printf("session fuzz: %llu runs, %llu outbound messages checked, %llu runs ended in disconnect, %llu invariant violations\n",
        (unsigned long long)iters, (unsigned long long)msgsOut, (unsigned long long)closedRuns, (unsigned long long)violations);
    return violations ? 1 : 0;
}

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "parse";
    const uint64_t iters = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 200000;
    const uint64_t seed = argc > 3 ? std::strtoull(argv[3], nullptr, 10) : 1;
    g_verbose = argc > 5;
    const uint64_t start = argc > 4 ? std::strtoull(argv[4], nullptr, 10) : 0;
    return mode == "session" ? fuzzSession(iters, seed, start) : fuzzParse(iters, seed);
}
