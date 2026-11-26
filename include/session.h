#pragma once
// FIX session layer (acceptor side): logon, heartbeats, sequence numbers, gap detection and resend.
//
// Time is always passed in (epoch milliseconds), never read from a clock, so every behaviour including
// heartbeat timeouts is deterministic and testable.
//
// Sequence rules implemented:
//   in-order            -> processed, expected++
//   too high (a gap)    -> one ResendRequest is sent, the message is dropped and the counterparty's replay refills it
//   too low, PossDup=Y  -> ignored (it is a replay we already have)
//   too low, otherwise  -> Logout "MsgSeqNum too low" and disconnect (protects against double-processing)
// A ResendRequest from the peer is served from a ring of sent messages: application messages are re-sent with
// PossDupFlag=Y and OrigSendingTime, administrative messages are collapsed into a SequenceReset-GapFill.
//
// Deliberate simplifications: the Logon message must carry MsgSeqNum 1 (no mid-day reconnect with a persisted
// sequence), one outstanding ResendRequest at a time, and nothing is persisted across process restarts.
#include "fix.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fix {

struct Transport {
    virtual void write(const char* data, size_t n) = 0;
    virtual void close() = 0;
    virtual ~Transport() = default;
};

struct AppHandler {
    // Return false if the message type is not an application message this handler knows (the session then
    // answers with a session-level Reject).
    virtual bool onApp(const Message& m, uint64_t nowMs) = 0;
    virtual void onLogon() {}
    virtual void onDisconnect() {}
    virtual ~AppHandler() = default;
};

struct SessionConfig {
    std::string selfId = "GATEWAY";
    std::vector<std::string> allowedPeers;  // empty = accept any SenderCompID
    uint32_t minHeartBtSec = 1, maxHeartBtSec = 60;
    uint64_t logonTimeoutMs = 5000;
};

struct SessionStats {
    uint64_t rx = 0, tx = 0, badChecksum = 0, malformed = 0, gapsDetected = 0, resendsServed = 0, resentMessages = 0,
             gapFills = 0, dupsIgnored = 0, sessionRejects = 0, heartbeatsSent = 0, testRequestsSent = 0;
};

class Session {
public:
    enum class State { AwaitLogon, Active, Closed };

    Session(const SessionConfig& cfg, Transport& t, AppHandler& h, uint64_t nowMs)
        : cfg_(cfg), tr_(t), app_(h), now_(nowMs), connectedAt_(nowMs), lastRecv_(nowMs), lastSent_(nowMs), store_(kStore) {}

    State state() const { return state_; }
    const SessionStats& stats() const { return stats_; }
    uint64_t nextIn() const { return nextIn_; }
    uint64_t nextOut() const { return nextOut_; }
    const std::string& peer() const { return peer_; }

    // ---- outbound API for the application layer: begin("8") ... add fields ... commit() ----
    Builder& begin(const char* type) { header(type, nextOut_, false, {}); return out_; }
    void commit() {
        std::string_view sv = out_.finish();
        if (sv.empty()) return;  // overflow: nothing sent, sequence not consumed
        store_[nextOut_ % kStore].assign(sv.data(), sv.size());
        tr_.write(sv.data(), sv.size());
        ++nextOut_; ++stats_.tx; lastSent_ = now_;
    }

    void onBytes(const char* data, size_t n, uint64_t nowMs) {
        if (state_ == State::Closed) return;
        now_ = nowMs;
        if (n > kRx - rxLen_) { close(); return; }  // peer sent more than we will buffer
        std::memcpy(rx_ + rxLen_, data, n); rxLen_ += n;
        size_t off = 0;
        while (off < rxLen_ && state_ != State::Closed) {
            ParseResult r = parse(rx_ + off, rxLen_ - off, msg_);
            if (r.err == ParseError::Incomplete) break;
            if (r.err == ParseError::BadBegin || r.err == ParseError::BadLength) { close(); break; }  // framing lost
            off += r.consumed;
            if (r.err == ParseError::BadChecksum) { ++stats_.badChecksum; continue; }
            if (r.err != ParseError::Ok) { ++stats_.malformed; continue; }
            ++stats_.rx; lastRecv_ = now_; testPending_ = false;
            handle(msg_);
        }
        if (off) { std::memmove(rx_, rx_ + off, rxLen_ - off); rxLen_ -= off; }
    }

    void onTick(uint64_t nowMs) {
        now_ = nowMs;
        if (state_ == State::AwaitLogon) { if (now_ - connectedAt_ >= cfg_.logonTimeoutMs) close(); return; }
        if (state_ != State::Active) return;
        const uint64_t hb = (uint64_t)hbSec_ * 1000;
        if (now_ - lastSent_ >= hb) { begin("0"); commit(); ++stats_.heartbeatsSent; }
        if (testPending_ && now_ - lastRecv_ >= 2 * hb) { logout("heartbeat timeout"); return; }
        if (!testPending_ && now_ - lastRecv_ >= hb + hb / 5) {
            begin("1").add(tag::TestReqID, "TEST"); commit(); testPending_ = true; ++stats_.testRequestsSent;
        }
    }

    void logout(const char* text) {
        if (state_ == State::Closed) return;
        begin("5").add(tag::Text, text); commit();
        close();
    }

private:
    static constexpr size_t kStore = 4096, kRx = 16384;

    void header(const char* type, uint64_t seq, bool possDup, std::string_view origTime) {
        out_.reset();
        out_.add(tag::MsgType, type).add(tag::SenderCompID, cfg_.selfId).add(tag::TargetCompID, peer_).add(tag::MsgSeqNum, seq);
        if (possDup) out_.add(tag::PossDupFlag, "Y");
        char t[24]; formatTime(now_, t);
        out_.add(tag::SendingTime, std::string_view(t, 21));
        if (possDup && !origTime.empty()) out_.add(tag::OrigSendingTime, origTime);
    }
    static bool isAdmin(char c) { return c == 'A' || c == '0' || c == '1' || c == '2' || c == '3' || c == '4' || c == '5'; }

    void close() {
        if (state_ == State::Closed) return;
        state_ = State::Closed;
        tr_.close();
        app_.onDisconnect();
    }
    void sendReject(uint64_t refSeq, int reason, const char* text) {
        begin("3").add(tag::RefSeqNum, refSeq).add(tag::SessionRejectReason, (uint64_t)reason).add(tag::Text, text);
        commit(); ++stats_.sessionRejects;
    }

    void handle(const Message& m) {
        const std::string_view t = m.get(tag::MsgType);
        if (t.size() != 1) { if (state_ == State::Active) sendReject(0, 11, "invalid MsgType"); else close(); return; }
        if (state_ == State::AwaitLogon) return handleLogon(m, t[0]);

        // header checks
        if (m.get(tag::SenderCompID) != peer_ || m.get(tag::TargetCompID) != cfg_.selfId) { logout("CompID problem"); return; }
        uint64_t seq = 0;
        if (!parseU64(m.get(tag::MsgSeqNum), seq) || seq == 0) { logout("missing or invalid MsgSeqNum"); return; }
        const bool possDup = m.get(tag::PossDupFlag) == "Y";
        const bool gapFill = t[0] == '4' && m.get(tag::GapFillFlag) == "Y";

        if (t[0] == '4' && !gapFill) {  // SequenceReset-Reset: honoured whatever its own MsgSeqNum is
            uint64_t ns = 0;
            if (parseU64(m.get(tag::NewSeqNo), ns) && ns > nextIn_) { nextIn_ = ns; resendPending_ = false; }
            else sendReject(seq, 5, "NewSeqNo must increase");
            return;
        }
        if (seq > nextIn_) {
            if (t[0] == '5') { respondLogout(); return; }
            if (!resendPending_) {
                begin("2").add(tag::BeginSeqNo, nextIn_).add(tag::EndSeqNo, (uint64_t)0); commit();
                resendPending_ = true; ++stats_.gapsDetected;
            }
            return;  // dropped; the replay brings it back in order
        }
        if (seq < nextIn_) {
            if (possDup) { ++stats_.dupsIgnored; return; }
            std::string txt = "MsgSeqNum too low, expecting " + std::to_string(nextIn_);
            logout(txt.c_str());
            return;
        }
        // seq == nextIn_
        resendPending_ = false;
        switch (t[0]) {
            case '0': ++nextIn_; break;
            case '1': {
                ++nextIn_;
                if (!m.has(tag::TestReqID)) { sendReject(seq, 1, "TestReqID missing"); break; }
                begin("0").add(tag::TestReqID, m.get(tag::TestReqID)); commit(); break;
            }
            case '2': ++nextIn_; serveResend(m); break;
            case '4': {  // GapFill
                uint64_t ns = 0;
                if (parseU64(m.get(tag::NewSeqNo), ns) && ns > seq) nextIn_ = ns;
                else { ++nextIn_; sendReject(seq, 5, "NewSeqNo must increase"); }
                break;
            }
            case '5': ++nextIn_; respondLogout(); break;
            case 'A': ++nextIn_; logout("already logged on"); break;
            case '3': ++nextIn_; break;  // session-level reject from the peer: nothing to do
            default:
                ++nextIn_;
                if (!app_.onApp(m, now_)) sendReject(seq, 11, "invalid MsgType");
        }
    }

    void respondLogout() { begin("5"); commit(); close(); }

    void handleLogon(const Message& m, char t) {
        if (t != 'A') { close(); return; }
        const std::string_view who = m.get(tag::SenderCompID);
        bool allowed = cfg_.allowedPeers.empty();
        for (auto& p : cfg_.allowedPeers) if (who == p) allowed = true;
        uint64_t seq = 0, hb = 0;
        if (!allowed || who.empty() || m.get(tag::TargetCompID) != cfg_.selfId || m.get(tag::EncryptMethod) != "0" ||
            !parseU64(m.get(tag::HeartBtInt), hb) || hb < cfg_.minHeartBtSec || hb > cfg_.maxHeartBtSec ||
            !parseU64(m.get(tag::MsgSeqNum), seq) || seq != 1) {
            close(); return;
        }
        peer_.assign(who.data(), who.size());
        hbSec_ = (uint32_t)hb; nextIn_ = 2; state_ = State::Active;
        begin("A").add(tag::EncryptMethod, "0").add(tag::HeartBtInt, hb); commit();
        app_.onLogon();
    }

    void serveResend(const Message& m) {
        uint64_t from = 0, to = 0;
        if (!parseU64(m.get(tag::BeginSeqNo), from) || !parseU64(m.get(tag::EndSeqNo), to) || from == 0) { sendReject(0, 5, "bad ResendRequest"); return; }
        const uint64_t last = nextOut_ - 1;  // nextOut_ already includes nothing sent for this request yet
        if (to == 0 || to > last) to = last;
        if (from > to) return;
        ++stats_.resendsServed;
        uint64_t gapStart = 0;
        auto flushGap = [&](uint64_t endExcl) {
            if (!gapStart) return;
            header("4", gapStart, true, {});
            out_.add(tag::GapFillFlag, "Y").add(tag::NewSeqNo, endExcl);
            raw();
            ++stats_.gapFills; gapStart = 0;
        };
        Message old;
        for (uint64_t s = from; s <= to; ++s) {
            const std::string& stored = store_[s % kStore];
            uint64_t storedSeq = 0;
            const bool usable = s + kStore > nextOut_ && !stored.empty() &&
                                parse(stored.data(), stored.size(), old).err == ParseError::Ok &&
                                parseU64(old.get(tag::MsgSeqNum), storedSeq) && storedSeq == s;
            if (!usable || isAdmin(old.get(tag::MsgType)[0])) { if (!gapStart) gapStart = s; continue; }
            flushGap(s);
            header(std::string(old.get(tag::MsgType)).c_str(), s, true, old.get(tag::SendingTime));
            for (int i = 0; i < old.count; ++i) {
                const int ft = old.fields[i].tag;
                if (ft == tag::BeginString || ft == tag::BodyLength || ft == tag::MsgType || ft == tag::SenderCompID ||
                    ft == tag::TargetCompID || ft == tag::MsgSeqNum || ft == tag::PossDupFlag || ft == tag::SendingTime ||
                    ft == tag::OrigSendingTime || ft == tag::CheckSum) continue;
                out_.add(ft, old.fields[i].value);
            }
            raw();
            ++stats_.resentMessages;
        }
        flushGap(to + 1);
    }
    // send out_ as it is, without consuming a sequence number or touching the store (used for replays)
    void raw() {
        std::string_view sv = out_.finish();
        if (sv.empty()) return;
        tr_.write(sv.data(), sv.size()); ++stats_.tx; lastSent_ = now_;
    }

    SessionConfig cfg_;
    Transport& tr_;
    AppHandler& app_;
    uint64_t now_, connectedAt_, lastRecv_, lastSent_;
    State state_ = State::AwaitLogon;
    std::string peer_;
    uint32_t hbSec_ = 30;
    uint64_t nextIn_ = 1, nextOut_ = 1;
    bool testPending_ = false, resendPending_ = false;
    char rx_[kRx];
    size_t rxLen_ = 0;
    Message msg_;
    Builder out_;
    std::vector<std::string> store_;
    SessionStats stats_;
};

}  // namespace fix
