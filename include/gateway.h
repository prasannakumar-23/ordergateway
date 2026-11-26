#pragma once
// Order-entry gateway application layer. Sits behind a Session and in front of a venue.
//   NewOrderSingle (D)       -> field validation -> pre-trade risk -> venue -> ExecutionReport(s)
//   OrderCancelRequest (F)   -> venue -> ExecutionReport(Canceled) or OrderCancelReject (9)
// Anything that fails validation or risk is answered with an ExecutionReport carrying ExecType=Rejected and a reason,
// and never reaches the venue.
#include "mock_exchange.h"
#include "risk.h"
#include "session.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace gw {

struct GatewayStats {
    uint64_t orders = 0, accepted = 0, rejected = 0, cancels = 0, cancelRejects = 0, fills = 0;
    uint64_t rejectBy[16] = {};
};

struct OrderState {
    std::string symbol; char side = 0; uint64_t qty = 0, cum = 0, leaves = 0; int64_t px = 0;
    __int128 notionalCum = 0; char status = '0';  // FIX OrdStatus
    bool open = false;
};

class Gateway : public fix::AppHandler {
public:
    Gateway(MockExchange& venue, int sessionId, Limits lim) : venue_(venue), id_(sessionId), risk_(lim) {}
    void bind(fix::Session* s) { s_ = s; }
    RiskEngine& risk() { return risk_; }
    const GatewayStats& stats() const { return stats_; }
    const std::unordered_map<std::string, OrderState>& orders() const { return orders_; }

    bool onApp(const fix::Message& m, uint64_t nowMs) override {
        const std::string_view t = m.get(fix::tag::MsgType);
        if (t == "D") { newOrder(m, nowMs); return true; }
        if (t == "F") { cancelOrder(m); return true; }
        return false;
    }

    // Deliver events produced by the venue for this session (also used for market-move fills).
    void onVenueEvents(const std::vector<VenueEvent>& evs) {
        for (const auto& e : evs) if (e.owner == id_) report(e);
    }

private:
    void newOrder(const fix::Message& m, uint64_t nowMs) {
        ++stats_.orders;
        using namespace fix;
        const std::string_view cl = m.get(tag::ClOrdID), sym = m.get(tag::Symbol);
        const std::string_view sd = m.get(tag::Side), ot = m.get(tag::OrdType);
        uint64_t qty = 0; int64_t px = 0;
        auto bad = [&](const char* why) { rejectOrder(cl, sym, sd.empty() ? '1' : sd[0], 0, Reject::Ok, why, 99); };
        if (cl.empty() || cl.size() > 20) return bad("missing or invalid ClOrdID");
        if (sym.empty()) return bad("missing Symbol");
        if (sd.size() != 1 || (sd[0] != '1' && sd[0] != '2')) return bad("invalid Side");
        if (ot.size() != 1 || (ot[0] != '1' && ot[0] != '2')) return bad("unsupported OrdType");
        if (!parseU64(m.get(tag::OrderQty), qty)) return bad("invalid OrderQty");
        if (ot[0] == '2' && !parsePrice(m.get(tag::Price), px)) return bad("invalid Price");

        OrderRequest r{cl, sym, sd[0], ot[0], qty, px};
        const Reject rj = risk_.check(r, nowMs);
        if (rj != Reject::Ok) {
            ++stats_.rejectBy[(int)rj];
            if (rj != Reject::DuplicateClOrdID) risk_.clOrdIdUsed(cl);
            rejectOrder(cl, sym, sd[0], qty, rj, text(rj), ordRejReason(rj));
            return;
        }
        risk_.clOrdIdUsed(cl);
        risk_.orderOpened();
        ++stats_.accepted;
        const std::string key(cl);
        OrderState& os = orders_[key];
        os = OrderState{std::string(sym), sd[0], qty, 0, qty, px, 0, '0', true};
        evs_.clear();
        venue_.submit(id_, key, os.symbol, sd[0], ot[0], qty, px, evs_);
        for (const auto& e : evs_) report(e);
    }

    void cancelOrder(const fix::Message& m) {
        using namespace fix;
        const std::string orig(m.get(tag::OrigClOrdID)), cl(m.get(tag::ClOrdID));
        ++stats_.cancels;
        if (orig.empty() || cl.empty()) { cancelReject(cl, orig, 1, "missing OrigClOrdID or ClOrdID"); return; }
        evs_.clear();
        venue_.cancel(id_, orig, evs_);
        for (auto& e : evs_) { cancelClId_ = cl; report(e); }
        cancelClId_.clear();
    }

    void rejectOrder(std::string_view cl, std::string_view sym, char side, uint64_t qty, Reject rj, const char* why, int reason) {
        using namespace fix;
        ++stats_.rejected;
        if (rj == Reject::Ok) ++stats_.rejectBy[0];
        auto& b = s_->begin("8");
        b.add(tag::OrderID, "NONE").add(tag::ExecID, nextExec()).add(tag::ExecTransType, "0").add(tag::ClOrdID, cl.empty() ? std::string_view("NONE") : cl)
         .add(tag::ExecType, "8").add(tag::OrdStatus, "8").add(tag::Symbol, sym.empty() ? std::string_view("NONE") : sym).addChar(tag::Side, side)
         .add(tag::OrderQty, qty).add(tag::LeavesQty, (uint64_t)0).add(tag::CumQty, (uint64_t)0).add(tag::AvgPx, "0")
         .add(tag::OrdRejReason, (uint64_t)reason).add(tag::Text, why);
        s_->commit();
    }
    void cancelReject(const std::string& cl, const std::string& orig, int reason, const char* why) {
        using namespace fix;
        ++stats_.cancelRejects;
        auto& b = s_->begin("9");
        b.add(tag::OrderID, "NONE").add(tag::ClOrdID, cl.empty() ? std::string_view("NONE") : std::string_view(cl))
         .add(tag::OrigClOrdID, orig.empty() ? std::string_view("NONE") : std::string_view(orig)).add(tag::OrdStatus, "8")
         .add(tag::CxlRejResponseTo, "1").add(tag::CxlRejReason, (uint64_t)reason).add(tag::Text, why);
        s_->commit();
    }

    void report(const VenueEvent& e) {
        using namespace fix;
        auto it = orders_.find(e.clOrdId);
        if (e.kind == VenueEvent::CancelReject) {
            cancelReject(cancelClId_.empty() ? e.clOrdId : cancelClId_, e.clOrdId, e.cxlRejReason, e.cxlRejReason ? "unknown order" : "too late to cancel");
            return;
        }
        if (it == orders_.end()) return;
        OrderState& o = it->second;
        const char* execType = "0"; char status = '0';
        switch (e.kind) {
            case VenueEvent::Ack: break;
            case VenueEvent::PartialFill: execType = "1"; status = '1'; break;
            case VenueEvent::Fill: execType = "2"; status = '2'; break;
            case VenueEvent::Canceled: execType = "4"; status = '4'; break;
            default: break;
        }
        if (e.lastQty) { o.notionalCum += (__int128)e.lastPx * e.lastQty; ++stats_.fills; }
        o.cum = e.cum; o.leaves = e.leaves; o.status = status;
        if (e.kind == VenueEvent::Fill || e.kind == VenueEvent::Canceled) { o.open = false; risk_.orderClosed(); }
        auto& b = s_->begin("8");
        b.add(tag::OrderID, e.orderId).add(tag::ExecID, nextExec()).add(tag::ExecTransType, "0").add(tag::ClOrdID, e.kind == VenueEvent::Canceled && !cancelClId_.empty() ? std::string_view(cancelClId_) : std::string_view(e.clOrdId));
        if (e.kind == VenueEvent::Canceled) b.add(tag::OrigClOrdID, e.clOrdId);
        b.add(tag::ExecType, execType).add(tag::OrdStatus, std::string_view(&status, 1)).add(tag::Symbol, o.symbol).addChar(tag::Side, o.side)
         .add(tag::OrderQty, o.qty);
        if (o.px) b.addPrice(tag::Price, o.px);
        b.add(tag::LeavesQty, o.leaves).add(tag::CumQty, o.cum);
        b.addPrice(tag::AvgPx, o.cum ? (int64_t)(o.notionalCum / (__int128)o.cum) : 0);
        if (e.lastQty) { b.add(tag::LastQty, e.lastQty); b.addPrice(tag::LastPx, e.lastPx); }
        s_->commit();
    }

    uint64_t nextExec() { return ++execId_; }

    MockExchange& venue_;
    int id_;
    RiskEngine risk_;
    fix::Session* s_ = nullptr;
    std::unordered_map<std::string, OrderState> orders_;
    std::vector<VenueEvent> evs_;
    std::string cancelClId_;
    uint64_t execId_ = 0;
    GatewayStats stats_;
};

}  // namespace gw
