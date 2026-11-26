#pragma once
// Pre-trade risk checks, applied in a fixed order before an order is allowed to reach the venue.
// Every check is a pure function of the order, the limits and the state held here, with time passed in.
#include "fix.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace gw {

enum class Reject : int {
    Ok = 0, UnknownSymbol, QtyZero, QtyTooLarge, BadPrice, NotionalTooLarge, PriceBand, RateLimit, TooManyOpen, DuplicateClOrdID
};
inline const char* text(Reject r) {
    switch (r) {
        case Reject::Ok: return "ok";
        case Reject::UnknownSymbol: return "unknown symbol";
        case Reject::QtyZero: return "quantity must be positive";
        case Reject::QtyTooLarge: return "order quantity exceeds limit";
        case Reject::BadPrice: return "invalid or missing price";
        case Reject::NotionalTooLarge: return "order value exceeds limit";
        case Reject::PriceBand: return "price outside allowed band around reference";
        case Reject::RateLimit: return "order rate limit exceeded";
        case Reject::TooManyOpen: return "too many open orders";
        case Reject::DuplicateClOrdID: return "duplicate ClOrdID";
    }
    return "rejected";
}
// FIX OrdRejReason (103)
inline int ordRejReason(Reject r) {
    switch (r) {
        case Reject::UnknownSymbol: return 1;
        case Reject::DuplicateClOrdID: return 6;
        case Reject::QtyTooLarge: case Reject::NotionalTooLarge: case Reject::TooManyOpen: case Reject::RateLimit: return 3;
        default: return 99;
    }
}

struct Limits {
    uint64_t maxQty = 10000;
    int64_t maxNotional = 1000000LL * fix::kPriceScale;  // price*qty in price units (1/10000), i.e. 1,000,000 currency units
    uint32_t bandBps = 500;                              // limit price must be within 5% of the reference
    uint32_t ratePerSec = 20, burst = 20;                // token bucket
    uint32_t maxOpen = 100;
};

struct OrderRequest {
    std::string_view clOrdId, symbol;
    char side = 0, ordType = 0;
    uint64_t qty = 0;
    int64_t price = 0;  // scaled; ignored for market orders
};

class RiskEngine {
public:
    explicit RiskEngine(Limits l = {}) : lim_(l), tokens_((double)l.burst) {}
    void setReference(const std::string& sym, int64_t px) { ref_[sym] = px; }
    void clOrdIdUsed(std::string_view id) { seen_.emplace(id); }
    void orderOpened() { ++open_; }
    void orderClosed() { if (open_) --open_; }
    uint32_t open() const { return open_; }

    Reject check(const OrderRequest& o, uint64_t nowMs) {
        auto it = ref_.find(std::string(o.symbol));
        if (it == ref_.end()) return Reject::UnknownSymbol;
        if (seen_.count(std::string(o.clOrdId))) return Reject::DuplicateClOrdID;
        if (o.qty == 0) return Reject::QtyZero;
        if (o.qty > lim_.maxQty) return Reject::QtyTooLarge;
        const int64_t ref = it->second;
        if (o.ordType == '2') {  // limit
            if (o.price <= 0) return Reject::BadPrice;
            const __int128 diff = o.price > ref ? (__int128)o.price - ref : (__int128)ref - o.price;
            if (diff * 10000 > (__int128)ref * lim_.bandBps) return Reject::PriceBand;
        }
        const int64_t px = o.ordType == '2' ? o.price : ref;
        if ((__int128)px * (__int128)o.qty > (__int128)lim_.maxNotional) return Reject::NotionalTooLarge;
        if (open_ >= lim_.maxOpen) return Reject::TooManyOpen;
        if (!takeToken(nowMs)) return Reject::RateLimit;  // last, so rejected orders above do not spend tokens
        return Reject::Ok;
    }

private:
    bool takeToken(uint64_t nowMs) {
        if (last_) tokens_ = std::min<double>(lim_.burst, tokens_ + (double)(nowMs - last_) * lim_.ratePerSec / 1000.0);
        last_ = nowMs;
        if (tokens_ < 1.0) return false;
        tokens_ -= 1.0; return true;
    }
    Limits lim_;
    std::unordered_map<std::string, int64_t> ref_;
    std::unordered_set<std::string> seen_;
    uint32_t open_ = 0;
    double tokens_;
    uint64_t last_ = 0;
};

}  // namespace gw
