// Big-endian byte writer / bounds-checked reader used by every codec.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace docsis {

using Bytes = std::vector<uint8_t>;
using Mac = std::array<uint8_t, 6>;

std::string mac_str(const Mac& m);

class Writer {
public:
    Bytes& out;
    explicit Writer(Bytes& o) : out(o) {}
    void u8(uint8_t v) { out.push_back(v); }
    void u16(uint16_t v) { out.push_back(uint8_t(v >> 8)); out.push_back(uint8_t(v)); }
    void u32(uint32_t v) { u16(uint16_t(v >> 16)); u16(uint16_t(v)); }
    void raw(const uint8_t* p, size_t n) { out.insert(out.end(), p, p + n); }
    void raw(const Bytes& b) { raw(b.data(), b.size()); }
    void mac(const Mac& m) { raw(m.data(), 6); }
    // TLV with a 1-byte type and 1-byte length (the common MMM form).
    void tlv(uint8_t t, const Bytes& v) { u8(t); u8(uint8_t(v.size())); raw(v); }
    void tlv8(uint8_t t, uint8_t v) { u8(t); u8(1); u8(v); }
    void tlv16(uint8_t t, uint16_t v) { u8(t); u8(2); u16(v); }
    void tlv32(uint8_t t, uint32_t v) { u8(t); u8(4); u32(v); }
    size_t pos() const { return out.size(); }
    void patch16(size_t at, uint16_t v) { out[at] = uint8_t(v >> 8); out[at + 1] = uint8_t(v); }
};

// Every read is bounds-checked; once a read fails, ok() stays false and all
// further reads return 0. Callers check ok() once at the end.
class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    bool ok() const { return ok_; }
    size_t left() const { return ok_ ? n_ - i_ : 0; }
    bool need(size_t k) { if (!ok_ || n_ - i_ < k) ok_ = false; return ok_; }
    uint8_t u8() { if (!need(1)) return 0; return p_[i_++]; }
    uint16_t u16() { if (!need(2)) return 0; uint16_t v = uint16_t(p_[i_] << 8 | p_[i_ + 1]); i_ += 2; return v; }
    uint32_t u32() { uint32_t hi = u16(); return hi << 16 | u16(); }
    Mac mac() { Mac m{}; if (need(6)) { std::memcpy(m.data(), p_ + i_, 6); i_ += 6; } return m; }
    Bytes raw(size_t k) { if (!need(k)) return {}; Bytes b(p_ + i_, p_ + i_ + k); i_ += k; return b; }
    const uint8_t* cur() const { return p_ + i_; }
    void fail() { ok_ = false; }
private:
    const uint8_t* p_;
    size_t n_, i_ = 0;
    bool ok_ = true;
};

}  // namespace docsis
