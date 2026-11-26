#pragma once
// Minimal FIX 4.2 wire layer: framing + parsing without allocation, and a fixed-buffer builder.
//
// Wire format: tag=value pairs separated by SOH (0x01).
//   8=FIX.4.2 | 9=<BodyLength> | 35=<MsgType> | ... | 10=<CheckSum> |
// BodyLength counts the bytes after the SOH that ends field 9, up to and including the SOH before "10=".
// CheckSum is the sum of every byte before "10=" modulo 256, as three digits.
//
// parse() is strict: any deviation is an error and the caller decides what to do (see ParseError).
// Fields are string_views into the caller's buffer, so nothing is copied or allocated.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace fix {

constexpr char SOH = '\x01';
constexpr size_t kMaxBody = 4096;  // reject absurd BodyLength values instead of waiting for them

namespace tag {
enum : int {
    BeginString = 8, BodyLength = 9, CheckSum = 10, MsgType = 35, MsgSeqNum = 34, SenderCompID = 49, TargetCompID = 56,
    SendingTime = 52, PossDupFlag = 43, OrigSendingTime = 122, EncryptMethod = 98, HeartBtInt = 108, TestReqID = 112,
    BeginSeqNo = 7, EndSeqNo = 16, NewSeqNo = 36, GapFillFlag = 123, Text = 58, RefSeqNum = 45, SessionRejectReason = 373,
    ClOrdID = 11, OrigClOrdID = 41, Symbol = 55, Side = 54, OrderQty = 38, OrdType = 40, Price = 44, TimeInForce = 59,
    OrderID = 37, ExecID = 17, ExecType = 150, OrdStatus = 39, LeavesQty = 151, CumQty = 14, LastQty = 32, LastPx = 31,
    AvgPx = 6, OrdRejReason = 103, CxlRejReason = 102, ExecTransType = 20, CxlRejResponseTo = 434
};
}

struct Field { int tag; std::string_view value; };

class Message {
public:
    static constexpr int kMaxFields = 64;
    Field fields[kMaxFields];
    int count = 0;
    bool has(int t) const { for (int i = 0; i < count; ++i) if (fields[i].tag == t) return true; return false; }
    std::string_view get(int t) const { for (int i = 0; i < count; ++i) if (fields[i].tag == t) return fields[i].value; return {}; }
};

enum class ParseError {
    Ok,
    Incomplete,    // need more bytes
    BadBegin,      // stream does not start with "8=FIX.4.2|9=": framing is lost, drop the connection
    BadLength,     // BodyLength unusable or trailer not where it says: framing is lost
    BadChecksum,   // frame boundaries are fine, contents are corrupt: skip this message
    Malformed,     // frame fine, fields are not (empty value, no '=', wrong header order): skip this message
    TooManyFields  // frame fine, more than kMaxFields: skip this message
};
struct ParseResult { ParseError err; size_t consumed; };  // consumed is meaningful for Ok, BadChecksum, Malformed, TooManyFields

inline bool isDigit(char c) { return c >= '0' && c <= '9'; }

inline ParseResult parse(const char* buf, size_t len, Message& m) {
    static const char kBegin[] = "8=FIX.4.2\x01";
    constexpr size_t kBeginLen = 10;
    const size_t cmp = len < kBeginLen ? len : kBeginLen;
    if (std::memcmp(buf, kBegin, cmp) != 0) return {ParseError::BadBegin, 0};
    if (len < kBeginLen) return {ParseError::Incomplete, 0};
    size_t p = kBeginLen;
    if (len <= p) return {ParseError::Incomplete, 0};
    if (buf[p] != '9') return {ParseError::BadBegin, 0};
    if (len <= p + 1) return {ParseError::Incomplete, 0};
    if (buf[p + 1] != '=') return {ParseError::BadBegin, 0};
    p += 2;
    size_t bodyLen = 0; int digits = 0;
    for (;;) {
        if (p >= len) return {ParseError::Incomplete, 0};
        const char c = buf[p];
        if (c == SOH) break;
        if (!isDigit(c) || digits >= 5) return {ParseError::BadLength, 0};
        bodyLen = bodyLen * 10 + (size_t)(c - '0'); ++digits; ++p;
    }
    if (digits == 0 || bodyLen == 0 || bodyLen > kMaxBody) return {ParseError::BadLength, 0};
    const size_t trailer = p + 1 + bodyLen;  // index of "10="
    const size_t total = trailer + 7;        // "10=" + 3 digits + SOH
    if (len < total) return {ParseError::Incomplete, 0};
    if (std::memcmp(buf + trailer, "10=", 3) != 0 || !isDigit(buf[trailer + 3]) || !isDigit(buf[trailer + 4]) ||
        !isDigit(buf[trailer + 5]) || buf[total - 1] != SOH)
        return {ParseError::BadLength, 0};
    unsigned sum = 0;
    for (size_t i = 0; i < trailer; ++i) sum += (unsigned char)buf[i];
    const unsigned want = (unsigned)((buf[trailer + 3] - '0') * 100 + (buf[trailer + 4] - '0') * 10 + (buf[trailer + 5] - '0'));
    if ((sum & 255u) != want) return {ParseError::BadChecksum, total};

    m.fields[0] = {tag::BeginString, std::string_view(buf + 2, 7)};  // consumed above as the fixed prefix
    m.fields[1] = {tag::BodyLength, std::string_view(buf + kBeginLen + 2, (size_t)digits)};
    m.count = 2;
    size_t i = kBeginLen + 2 + (size_t)digits + 1;  // first byte after the BodyLength field
    while (i < trailer) {  // body fields only; the checksum field is the fixed 7-byte trailer, added below
        int t = 0, td = 0;
        while (i < trailer && isDigit(buf[i])) { if (td >= 5) return {ParseError::Malformed, total}; t = t * 10 + (buf[i] - '0'); ++td; ++i; }
        if (td == 0 || t == 0 || i >= trailer || buf[i] != '=') return {ParseError::Malformed, total};
        ++i;
        const size_t vs = i;
        while (i < trailer && buf[i] != SOH) ++i;
        if (i >= trailer || i == vs) return {ParseError::Malformed, total};  // unterminated before the trailer, or empty value
        if (t == tag::CheckSum || t == tag::BodyLength || t == tag::BeginString) return {ParseError::Malformed, total};  // header/trailer tags cannot appear in the body
        if (m.count >= Message::kMaxFields - 3) return {ParseError::TooManyFields, total};
        m.fields[m.count++] = {t, std::string_view(buf + vs, i - vs)};
        ++i;
    }
    m.fields[m.count++] = {tag::CheckSum, std::string_view(buf + trailer + 3, 3)};
    if (m.count < 4 || m.fields[2].tag != tag::MsgType) return {ParseError::Malformed, total};
    return {ParseError::Ok, total};
}

// ---- number helpers -----------------------------------------------------------------------------------------------
inline bool parseU64(std::string_view s, uint64_t& out) {
    if (s.empty() || s.size() > 19) return false;
    uint64_t v = 0;
    for (char c : s) { if (!isDigit(c)) return false; v = v * 10 + (uint64_t)(c - '0'); }
    out = v; return true;
}
// Decimal price -> integer in 1/10000 units. At most 4 decimals, no sign, at most 9 integer digits.
constexpr int64_t kPriceScale = 10000;
inline bool parsePrice(std::string_view s, int64_t& out) {
    if (s.empty()) return false;
    size_t i = 0; int64_t ip = 0; size_t id = 0;
    while (i < s.size() && isDigit(s[i])) { ip = ip * 10 + (s[i] - '0'); ++i; if (++id > 9) return false; }
    if (id == 0) return false;
    int64_t frac = 0; int fd = 0;
    if (i < s.size()) {
        if (s[i] != '.') return false;
        ++i;
        if (i == s.size()) return false;
        while (i < s.size() && isDigit(s[i])) { if (fd >= 4) return false; frac = frac * 10 + (s[i] - '0'); ++fd; ++i; }
        if (i != s.size()) return false;
    }
    for (; fd < 4; ++fd) frac *= 10;
    out = ip * kPriceScale + frac;
    return true;
}

// "YYYYMMDD-HH:MM:SS.sss" (21 chars) from milliseconds since the Unix epoch, UTC.
inline void formatTime(uint64_t epochMs, char* out) {
    const uint64_t ms = epochMs % 1000, secs = epochMs / 1000;
    const uint64_t days = secs / 86400, rem = secs % 86400;
    // civil-from-days (H. Hinnant)
    int64_t z = (int64_t)days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    const int64_t d = doy - (153 * mp + 2) / 5 + 1;
    const int64_t mo = mp < 10 ? mp + 3 : mp - 9;
    if (mo <= 2) ++y;
    auto w2 = [&](char* o, uint64_t v) { o[0] = (char)('0' + v / 10 % 10); o[1] = (char)('0' + v % 10); };
    out[0] = (char)('0' + y / 1000 % 10); out[1] = (char)('0' + y / 100 % 10); w2(out + 2, (uint64_t)(y % 100));
    w2(out + 4, (uint64_t)mo); w2(out + 6, (uint64_t)d); out[8] = '-';
    w2(out + 9, rem / 3600); out[11] = ':'; w2(out + 12, rem / 60 % 60); out[14] = ':'; w2(out + 15, rem % 60);
    out[17] = '.'; out[18] = (char)('0' + ms / 100); out[19] = (char)('0' + ms / 10 % 10); out[20] = (char)('0' + ms % 10);
}

// ---- builder --------------------------------------------------------------------------------------------------------
// Fixed storage, no allocation. Add body fields (starting with 35), then finish() wraps them in 8/9 ... 10.
class Builder {
public:
    static constexpr size_t kBody = 1536;
    void reset() { bn_ = 0; ok_ = true; }
    Builder& add(int t, std::string_view v) { if (v.empty()) ok_ = false;  // an empty value is not valid FIX: refuse to emit the message
        putInt((uint64_t)t); put('='); for (char c : v) put(c); put(SOH); return *this; }
    Builder& add(int t, const char* v) { return add(t, std::string_view(v)); }
    Builder& add(int t, uint64_t v) { char b[24]; return add(t, num(v, b)); }
    Builder& addChar(int t, char c) { return add(t, std::string_view(&c, 1)); }
    Builder& addPrice(int t, int64_t scaled) {
        char b[32]; size_t n = 0; char tmp[24]; size_t tn = 0;
        uint64_t ip = (uint64_t)(scaled / kPriceScale), fr = (uint64_t)(scaled % kPriceScale);
        do { tmp[tn++] = (char)('0' + ip % 10); ip /= 10; } while (ip);
        while (tn) b[n++] = tmp[--tn];
        if (fr) { b[n++] = '.'; char f[4] = {(char)('0' + fr / 1000 % 10), (char)('0' + fr / 100 % 10), (char)('0' + fr / 10 % 10), (char)('0' + fr % 10)}; int e = 4; while (e > 0 && f[e - 1] == '0') --e; for (int i = 0; i < e; ++i) b[n++] = f[i]; }
        return add(t, std::string_view(b, n));
    }
    bool ok() const { return ok_; }
    // Returns the complete message, or an empty view if the body overflowed.
    std::string_view finish() {
        if (!ok_) return {};
        size_t n = 0;
        auto o = [&](char c) { out_[n++] = c; };
        for (const char* s = "8=FIX.4.2\x01" "9="; *s; ++s) o(*s);
        char b[24]; for (char c : num(bn_, b)) o(c);
        o(SOH);
        std::memcpy(out_ + n, body_, bn_); n += bn_;
        unsigned sum = 0; for (size_t i = 0; i < n; ++i) sum += (unsigned char)out_[i];
        sum &= 255u;
        o('1'); o('0'); o('='); o((char)('0' + sum / 100)); o((char)('0' + sum / 10 % 10)); o((char)('0' + sum % 10)); o(SOH);
        return std::string_view(out_, n);
    }
private:
    static std::string_view num(uint64_t v, char* b) { size_t n = 0; char t[24]; size_t tn = 0; do { t[tn++] = (char)('0' + v % 10); v /= 10; } while (v); while (tn) b[n++] = t[--tn]; return std::string_view(b, n); }
    void put(char c) { if (bn_ < kBody) body_[bn_++] = c; else ok_ = false; }
    void putInt(uint64_t v) { char b[24]; for (char c : num(v, b)) put(c); }
    char body_[kBody];
    char out_[kBody + 64];
    size_t bn_ = 0;
    bool ok_ = true;
};

}  // namespace fix
