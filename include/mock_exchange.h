#pragma once
// A deliberately small stand-in for an exchange, used so the gateway has something to talk to. It is NOT a
// matching engine: there is no book and no price-time priority. Rules (deterministic):
//   * every accepted order is acknowledged (New)
//   * a market order, or a limit order that crosses the reference price, fills at the reference price
//     (a limit order of 200 or more fills half immediately and the rest rests)
//   * other limit orders rest; they fill in full when the reference price moves through their limit
//   * cancel of a resting order succeeds; cancel of a filled order is "too late"; of an unknown one "unknown order"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace gw {

struct VenueEvent {
    enum Kind { Ack, PartialFill, Fill, Canceled, CancelReject } kind;
    explicit VenueEvent(Kind k = Ack) : kind(k) {}
    int owner = 0;                 // session that owns the order
    std::string clOrdId;
    uint64_t orderId = 0, lastQty = 0, leaves = 0, cum = 0;
    int64_t lastPx = 0;
    int cxlRejReason = 0;          // 0 too late, 1 unknown order
};

class MockExchange {
public:
    void setReference(const std::string& sym, int64_t px, std::vector<VenueEvent>* moved = nullptr) {
        ref_[sym] = px;
        if (!moved) return;
        for (auto& kv : orders_) {
            Order& o = kv.second;
            if (o.leaves == 0 || o.symbol != sym) continue;
            if (crosses(o, px)) fillAll(o, px, *moved);
        }
    }
    void submit(int owner, const std::string& clOrdId, const std::string& sym, char side, char ordType, uint64_t qty, int64_t px,
                std::vector<VenueEvent>& out) {
        Order& o = orders_[key(owner, clOrdId)];
        o = Order{owner, clOrdId, sym, side, ordType, qty, qty, 0, px, ++nextOrderId_};
        out.push_back(ev(VenueEvent::Ack, o, 0, 0));
        const int64_t ref = ref_.count(sym) ? ref_[sym] : px;
        if (ordType == '1' || crosses(o, ref)) {
            if (ordType == '2' && qty >= 200) {
                const uint64_t half = qty / 2;
                o.leaves -= half; o.cum += half;
                out.push_back(ev(VenueEvent::PartialFill, o, half, ref));
            } else fillAll(o, ref, out);
        }
    }
    void cancel(int owner, const std::string& clOrdId, std::vector<VenueEvent>& out) {
        auto it = orders_.find(key(owner, clOrdId));
        if (it == orders_.end()) {
            VenueEvent e(VenueEvent::CancelReject); e.owner = owner; e.clOrdId = clOrdId; e.cxlRejReason = 1; out.push_back(e); return;
        }
        Order& o = it->second;
        if (o.leaves == 0) { VenueEvent e = ev(VenueEvent::CancelReject, o, 0, 0); e.cxlRejReason = 0; out.push_back(e); return; }
        o.leaves = 0; o.canceled = true;
        out.push_back(ev(VenueEvent::Canceled, o, 0, 0));
    }
    int64_t reference(const std::string& s) const { auto i = ref_.find(s); return i == ref_.end() ? 0 : i->second; }

private:
    struct Order { int owner; std::string clOrdId, symbol; char side, ordType; uint64_t qty, leaves, cum; int64_t px; uint64_t id; bool canceled = false; };
    static std::string key(int owner, const std::string& id) { return std::to_string(owner) + ":" + id; }
    static bool crosses(const Order& o, int64_t ref) { return o.ordType == '1' || (o.side == '1' ? o.px >= ref : o.px <= ref); }
    static VenueEvent ev(VenueEvent::Kind k, const Order& o, uint64_t lastQty, int64_t lastPx) {
        VenueEvent e(k); e.owner = o.owner; e.clOrdId = o.clOrdId; e.orderId = o.id; e.lastQty = lastQty; e.lastPx = lastPx; e.leaves = o.leaves; e.cum = o.cum; return e;
    }
    void fillAll(Order& o, int64_t px, std::vector<VenueEvent>& out) {
        const uint64_t q = o.leaves; o.cum += q; o.leaves = 0;
        out.push_back(ev(VenueEvent::Fill, o, q, px));
    }
    std::unordered_map<std::string, int64_t> ref_;
    std::unordered_map<std::string, Order> orders_;
    uint64_t nextOrderId_ = 1000;
};

}  // namespace gw
