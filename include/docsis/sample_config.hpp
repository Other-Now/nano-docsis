// Canned contents shared by the CMTS, the CM and the tests: the UCD/MDD the
// CMTS advertises, the REG-REQ-MP TLVs a CM sends, and a filler Ethernet frame.
#pragma once
#include "docsis/mmm.hpp"

namespace docsis {

inline Ucd default_ucd(uint8_t ccc = 1) {
    Ucd u;
    u.ccc = ccc;
    u.preamble = Bytes(16, 0xCC);
    //            iuc            mod pre  T   k  maxb guard
    u.bursts = {{IUC_REQ, 1, 64, 0, 16, 0, 8},
                {IUC_INIT_MAINT, 1, 128, 5, 34, 0, 48},
                {IUC_STATION_MAINT, 1, 128, 5, 34, 0, 48},
                {IUC_SHORT, 2, 72, 5, 75, 6, 8},
                {IUC_LONG, 2, 80, 8, 220, 0, 8}};
    return u;
}

inline Mdd default_mdd(uint8_t ccc = 1) {
    Mdd m;
    m.ccc = ccc;
    m.ds_chans = {{1, 603'000'000, true}, {2, 609'000'000, false}};
    return m;
}

// REG-REQ-MP TLVs: Network Access Control (3), Modem Capabilities (5) with
// Concatenation (5.1) and DOCSIS version (5.2, 3 = 3.0), Vendor ID (8).
inline Bytes cm_reg_tlvs() {
    Bytes t;
    Writer w(t);
    w.tlv8(3, 1);
    Bytes caps;
    Writer c(caps);
    c.tlv8(1, 1);
    c.tlv8(2, 3);  // 3 = DOCSIS 3.0
    w.tlv(5, caps);
    w.tlv(8, Bytes{0x00, 0x11, 0x22});
    return t;
}

// A plausible Ethernet II / IPv4 / UDP frame of exactly `len` bytes (no FCS).
inline Bytes sample_eth(const Mac& src, size_t len) {
    if (len < 42) len = 42;
    Bytes e;
    Writer w(e);
    w.mac(Mac{0x00, 0x10, 0x95, 0x00, 0x00, 0x01});
    w.mac(src);
    w.u16(0x0800);
    uint16_t ip_len = uint16_t(len - 14);
    size_t ip_at = e.size();
    w.u8(0x45); w.u8(0); w.u16(ip_len); w.u16(0); w.u16(0x4000); w.u8(64); w.u8(17); w.u16(0);
    w.u32(0x0A000000u | src[4] << 8 | src[5]); w.u32(0x0A0000FE);
    uint32_t sum = 0;
    for (size_t i = ip_at; i < ip_at + 20; i += 2) sum += uint32_t(e[i] << 8 | e[i + 1]);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    e[ip_at + 10] = uint8_t(~sum >> 8); e[ip_at + 11] = uint8_t(~sum);
    w.u16(5000); w.u16(9); w.u16(uint16_t(ip_len - 20)); w.u16(0);  // UDP, checksum 0 = none
    while (e.size() < len) e.push_back(uint8_t(e.size()));
    return e;
}

}  // namespace docsis
