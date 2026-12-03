// The emulated PHY. Every UDP datagram is a 16-byte shim followed by one
// DOCSIS MAC frame. The shim carries what a real RF PHY would give the MAC
// for free: which minislot an upstream burst occupied, and how far off the
// burst's timing/power were (so the CMTS can range the modem).
#pragma once
#include <cstdint>

#include "docsis/bytes.hpp"

namespace docsis {

enum ShimKind : uint8_t { SHIM_DS = 1, SHIM_US = 2, SHIM_HELLO = 3 };

struct Shim {
    uint8_t kind = SHIM_DS;
    uint32_t slot = 0;        // US: first minislot of the burst. DS: CMTS minislot "now".
    int32_t timing_err = 0;   // US: residual timing error, units of 6.25us/64
    int8_t power_err = 0;     // US: residual power error, 1/4 dB
};

constexpr size_t SHIM_LEN = 16;
constexpr uint16_t SHIM_MAGIC = 0x4E44;  // "ND"

inline void put_shim(Bytes& out, const Shim& s) {
    Writer w(out);
    w.u16(SHIM_MAGIC); w.u8(s.kind); w.u8(0);
    w.u32(s.slot); w.u32(uint32_t(s.timing_err)); w.u8(uint8_t(s.power_err));
    w.u8(0); w.u8(0); w.u8(0);
}

inline bool get_shim(const uint8_t* p, size_t n, Shim& s) {
    Reader r(p, n);
    if (r.u16() != SHIM_MAGIC) return false;
    s.kind = r.u8(); r.u8();
    s.slot = r.u32(); s.timing_err = int32_t(r.u32()); s.power_err = int8_t(r.u8());
    return r.ok() && n >= SHIM_LEN;
}

}  // namespace docsis
