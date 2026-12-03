#include "docsis/mmm.hpp"

#include <cstdio>

#include "docsis/crc.hpp"

namespace docsis {

std::string mac_str(const Mac& m) {
    char b[18];
    std::snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}

const char* err_str(Err e) {
    switch (e) {
        case Err::Ok: return "ok";
        case Err::Short: return "short";
        case Err::BadHcs: return "bad-hcs";
        case Err::BadLen: return "bad-len";
        case Err::Ehdr: return "ehdr-unsupported";
        case Err::BadFc: return "bad-fc";
        case Err::BadLlc: return "bad-llc";
        case Err::BadMsgLen: return "bad-msglen";
        case Err::BadCrc: return "bad-crc";
        case Err::UnknownType: return "unknown-type";
        case Err::BadVersion: return "bad-version";
        case Err::BadBody: return "bad-body";
        case Err::BadTlv: return "bad-tlv";
    }
    return "?";
}

const char* msg_name(uint8_t t) {
    switch (t) {
        case T_SYNC: return "SYNC";
        case T_UCD: return "UCD";
        case T_MAP: return "MAP";
        case T_RNG_REQ: return "RNG-REQ";
        case T_RNG_RSP: return "RNG-RSP";
        case T_REG_ACK: return "REG-ACK";
        case T_MDD: return "MDD";
        case T_REG_REQ_MP: return "REG-REQ-MP";
        case T_REG_RSP_MP: return "REG-RSP-MP";
    }
    return "?";
}

namespace {
// Fuzz builds skip HCS/CRC verification: random mutations almost never carry
// a valid CRC, so without this the fuzzer never gets past the frame header.
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
constexpr bool kVerifyChecksums = false;
#else
constexpr bool kVerifyChecksums = true;
#endif

struct TypeOf {
    uint8_t operator()(const Sync&) const { return T_SYNC; }
    uint8_t operator()(const Ucd&) const { return T_UCD; }
    uint8_t operator()(const MapMsg&) const { return T_MAP; }
    uint8_t operator()(const RngReq&) const { return T_RNG_REQ; }
    uint8_t operator()(const RngRsp&) const { return T_RNG_RSP; }
    uint8_t operator()(const RegReqMp&) const { return T_REG_REQ_MP; }
    uint8_t operator()(const RegRspMp&) const { return T_REG_RSP_MP; }
    uint8_t operator()(const RegAck&) const { return T_REG_ACK; }
    uint8_t operator()(const Mdd&) const { return T_MDD; }
};

uint8_t version_for(uint8_t type) {
    switch (type) {
        case T_REG_ACK: return 2;
        case T_MDD: case T_REG_REQ_MP: case T_REG_RSP_MP: return 4;
        default: return 1;
    }
}

bool uses_timing_hdr(uint8_t type) { return type == T_SYNC || type == T_RNG_REQ; }

// ---------------------------------------------------------------- encoders
void put_body(Writer& w, const Sync& s) { w.u32(s.timestamp); }

void put_body(Writer& w, const Ucd& u) {
    w.u8(u.us_ch); w.u8(u.ccc); w.u8(u.minislot_size); w.u8(u.ds_ch);
    w.tlv8(1, u.mod_rate);
    w.tlv32(2, u.freq_hz);
    if (!u.preamble.empty()) w.tlv(3, u.preamble);
    for (const auto& b : u.bursts) {
        Bytes v;
        Writer s(v);
        s.u8(b.iuc);
        s.tlv8(1, b.modulation);
        s.tlv8(2, 1);  // differential encoding off
        s.tlv16(3, b.preamble_len);
        s.tlv16(4, 0);  // preamble value offset
        s.tlv8(5, b.fec_t);
        s.tlv8(6, b.fec_k);
        s.tlv16(7, 0x0152);  // scrambler seed
        s.tlv8(8, b.max_burst);
        s.tlv8(9, b.guard);
        s.tlv8(10, 1);  // last codeword fixed
        s.tlv8(11, 1);  // scrambler on
        w.tlv(4, v);
    }
}

void put_body(Writer& w, const MapMsg& m) {
    w.u8(m.us_ch); w.u8(m.ucd_count); w.u8(uint8_t(m.ies.size())); w.u8(0);
    w.u32(m.alloc_start); w.u32(m.ack_time);
    w.u8(m.rng_bo_start); w.u8(m.rng_bo_end); w.u8(m.data_bo_start); w.u8(m.data_bo_end);
    for (const auto& ie : m.ies)
        w.u32(uint32_t(ie.sid & 0x3FFF) << 18 | uint32_t(ie.iuc & 0xF) << 14 | (ie.offset & 0x3FFF));
}

void put_body(Writer& w, const RngReq& r) { w.u16(r.sid); w.u8(r.ds_ch); w.u8(0); }

void put_body(Writer& w, const RngRsp& r) {
    w.u16(r.sid); w.u8(r.us_ch);
    if (r.timing_adj) w.tlv32(1, uint32_t(*r.timing_adj));
    if (r.power_adj) w.tlv8(2, uint8_t(*r.power_adj));
    if (r.freq_adj) w.tlv16(3, uint16_t(*r.freq_adj));
    if (r.status) w.tlv8(5, *r.status);
}

void put_body(Writer& w, const RegReqMp& r) { w.u16(r.sid); w.u8(r.nfrag); w.u8(r.seq); w.raw(r.tlvs); }
void put_body(Writer& w, const RegRspMp& r) {
    w.u16(r.sid); w.u8(r.response); w.u8(r.nfrag); w.u8(r.seq); w.raw(r.tlvs);
}
void put_body(Writer& w, const RegAck& r) { w.u16(r.sid); w.u8(r.response); w.raw(r.tlvs); }

void put_body(Writer& w, const Mdd& m) {
    w.u8(m.ccc); w.u8(m.nfrag); w.u8(m.seq); w.u8(m.dcid);
    for (const auto& c : m.ds_chans) {
        Bytes v;
        Writer s(v);
        s.tlv8(1, c.id);
        s.tlv32(2, c.freq_hz);
        s.tlv8(4, c.primary ? 1 : 0);
        w.tlv(1, v);
    }
}

Bytes mac_frame(uint8_t fc, uint8_t parm, uint16_t len_or_sid, const Bytes& payload, const Bytes& ehdr = {}) {
    Bytes out;
    out.reserve(MAC_HDR_LEN + ehdr.size() + payload.size());
    Writer w(out);
    w.u8(fc); w.u8(parm); w.u16(len_or_sid);
    w.raw(ehdr);
    uint16_t hcs = crc16_x25(out.data(), out.size());  // covers FC..EHDR
    w.u8(uint8_t(hcs)); w.u8(uint8_t(hcs >> 8));  // X.25 FCS goes low byte first
    w.raw(payload);
    return out;
}

void put_fcs(Bytes& b, size_t from) {
    uint32_t c = crc32_eth(b.data() + from, b.size() - from);
    for (int i = 0; i < 4; ++i) b.push_back(uint8_t(c >> (8 * i)));  // Ethernet FCS is LSB first
}

bool check_fcs(const uint8_t* p, size_t n) {  // n includes the 4 FCS bytes
    uint32_t c = crc32_eth(p, n - 4);
    for (int i = 0; i < 4; ++i)
        if (p[n - 4 + i] != uint8_t(c >> (8 * i))) return false;
    return true;
}

// ---------------------------------------------------------------- decoders
// Walks 1-byte-type/1-byte-length TLVs, calling f(type, Reader-for-value).
template <class F>
bool walk_tlvs(const uint8_t* p, size_t n, F&& f) {
    Reader r(p, n);
    while (r.left() > 0) {
        uint8_t t = r.u8();
        uint8_t l = r.u8();
        if (!r.ok() || r.left() < l) return false;
        Reader v(r.cur(), l);
        if (!f(t, v)) return false;
        r.raw(l);
    }
    return r.ok();
}

// Reads exactly `len` bytes of a fixed-size TLV value.
bool fixed(Reader& v, size_t len) { return v.left() == len; }

Err get_body(Reader& r, Sync& s) {
    s.timestamp = r.u32();
    return r.ok() && r.left() == 0 ? Err::Ok : Err::BadBody;
}

Err get_body(Reader& r, Ucd& u) {
    u.us_ch = r.u8(); u.ccc = r.u8(); u.minislot_size = r.u8(); u.ds_ch = r.u8();
    if (!r.ok()) return Err::BadBody;
    bool ok = walk_tlvs(r.cur(), r.left(), [&](uint8_t t, Reader& v) {
        switch (t) {
            case 1: if (!fixed(v, 1)) return false; u.mod_rate = v.u8(); return true;
            case 2: if (!fixed(v, 4)) return false; u.freq_hz = v.u32(); return true;
            case 3: u.preamble = v.raw(v.left()); return true;
            case 4: {
                BurstDesc b;
                b.iuc = v.u8();
                if (!v.ok()) return false;
                bool sub = walk_tlvs(v.cur(), v.left(), [&](uint8_t st, Reader& sv) {
                    switch (st) {
                        case 1: if (!fixed(sv, 1)) return false; b.modulation = sv.u8(); return true;
                        case 3: if (!fixed(sv, 2)) return false; b.preamble_len = sv.u16(); return true;
                        case 5: if (!fixed(sv, 1)) return false; b.fec_t = sv.u8(); return true;
                        case 6: if (!fixed(sv, 1)) return false; b.fec_k = sv.u8(); return true;
                        case 8: if (!fixed(sv, 1)) return false; b.max_burst = sv.u8(); return true;
                        case 9: if (!fixed(sv, 1)) return false; b.guard = sv.u8(); return true;
                        default: return true;  // other burst attributes are not modelled
                    }
                });
                if (!sub) return false;
                u.bursts.push_back(b);
                return true;
            }
            default: return true;  // unknown top-level TLV: skip
        }
    });
    return ok ? Err::Ok : Err::BadTlv;
}

Err get_body(Reader& r, MapMsg& m) {
    m.us_ch = r.u8(); m.ucd_count = r.u8();
    uint8_t n = r.u8();
    r.u8();  // reserved
    m.alloc_start = r.u32(); m.ack_time = r.u32();
    m.rng_bo_start = r.u8(); m.rng_bo_end = r.u8(); m.data_bo_start = r.u8(); m.data_bo_end = r.u8();
    if (!r.ok()) return Err::BadBody;
    if (m.rng_bo_start > 15 || m.rng_bo_end > 15 || m.data_bo_start > 15 || m.data_bo_end > 15)
        return Err::BadBody;
    if (r.left() != size_t(n) * 4) return Err::BadBody;
    m.ies.resize(n);
    for (auto& ie : m.ies) {
        uint32_t w = r.u32();
        ie.sid = uint16_t(w >> 18);
        ie.iuc = uint8_t(w >> 14 & 0xF);
        ie.offset = uint16_t(w & 0x3FFF);
    }
    return r.ok() ? Err::Ok : Err::BadBody;
}

Err get_body(Reader& r, RngReq& q) {
    q.sid = r.u16(); q.ds_ch = r.u8(); r.u8();
    return r.ok() && r.left() == 0 ? Err::Ok : Err::BadBody;
}

Err get_body(Reader& r, RngRsp& s) {
    s.sid = r.u16(); s.us_ch = r.u8();
    if (!r.ok()) return Err::BadBody;
    bool ok = walk_tlvs(r.cur(), r.left(), [&](uint8_t t, Reader& v) {
        switch (t) {
            case 1: if (!fixed(v, 4)) return false; s.timing_adj = int32_t(v.u32()); return true;
            case 2: if (!fixed(v, 1)) return false; s.power_adj = int8_t(v.u8()); return true;
            case 3: if (!fixed(v, 2)) return false; s.freq_adj = int16_t(v.u16()); return true;
            case 5: if (!fixed(v, 1)) return false; s.status = v.u8(); return true;
            default: return true;
        }
    });
    return ok ? Err::Ok : Err::BadTlv;
}

Err get_tail_tlvs(Reader& r, Bytes& out) {
    if (!r.ok()) return Err::BadBody;
    if (!tlvs_well_formed(r.cur(), r.left())) return Err::BadTlv;
    out = r.raw(r.left());
    return Err::Ok;
}

Err get_body(Reader& r, RegReqMp& q) {
    q.sid = r.u16(); q.nfrag = r.u8(); q.seq = r.u8();
    if (r.ok() && (q.seq == 0 || q.seq > q.nfrag)) return Err::BadBody;  // fragments count from 1
    return get_tail_tlvs(r, q.tlvs);
}
Err get_body(Reader& r, RegRspMp& q) {
    q.sid = r.u16(); q.response = r.u8(); q.nfrag = r.u8(); q.seq = r.u8();
    if (r.ok() && (q.seq == 0 || q.seq > q.nfrag)) return Err::BadBody;
    return get_tail_tlvs(r, q.tlvs);
}
Err get_body(Reader& r, RegAck& q) {
    q.sid = r.u16(); q.response = r.u8();
    return get_tail_tlvs(r, q.tlvs);
}

Err get_body(Reader& r, Mdd& m) {
    m.ccc = r.u8(); m.nfrag = r.u8(); m.seq = r.u8(); m.dcid = r.u8();
    if (!r.ok()) return Err::BadBody;
    if (m.seq == 0 || m.seq > m.nfrag) return Err::BadBody;
    bool ok = walk_tlvs(r.cur(), r.left(), [&](uint8_t t, Reader& v) {
        if (t != 1) return true;
        DsChan c;
        bool sub = walk_tlvs(v.cur(), v.left(), [&](uint8_t st, Reader& sv) {
            switch (st) {
                case 1: if (!fixed(sv, 1)) return false; c.id = sv.u8(); return true;
                case 2: if (!fixed(sv, 4)) return false; c.freq_hz = sv.u32(); return true;
                case 4: if (!fixed(sv, 1)) return false; c.primary = sv.u8() != 0; return true;
                default: return true;
            }
        });
        if (!sub) return false;
        m.ds_chans.push_back(c);
        return true;
    });
    return ok ? Err::Ok : Err::BadTlv;
}

template <class T>
Err decode_as(Reader& r, Body& out) {
    T t;
    Err e = get_body(r, t);
    if (e == Err::Ok) out = std::move(t);
    return e;
}
}  // namespace

bool tlvs_well_formed(const uint8_t* p, size_t n) {
    return walk_tlvs(p, n, [](uint8_t, Reader&) { return true; });
}

uint8_t msg_type(const Body& b) { return std::visit(TypeOf{}, b); }
uint8_t msg_version(const Body& b) { return version_for(msg_type(b)); }

Bytes encode(const Mmm& m) {
    uint8_t type = msg_type(m.body);
    Bytes pl;
    Writer w(pl);
    w.mac(m.da); w.mac(m.sa);
    size_t len_at = w.pos();
    w.u16(0);
    w.u8(0); w.u8(0); w.u8(0x03);  // DSAP, SSAP, UI control
    w.u8(version_for(type)); w.u8(type); w.u8(0);
    std::visit([&](const auto& b) { put_body(w, b); }, m.body);
    w.patch16(len_at, uint16_t(pl.size() - 14));  // DSAP .. end of payload
    put_fcs(pl, 0);
    return mac_frame(uses_timing_hdr(type) ? FC_TIMING : FC_MGMT, 0, uint16_t(pl.size()), pl);
}

Bytes encode(const ReqFrame& r) { return mac_frame(FC_REQ, r.minislots, r.sid, {}); }

Bytes encode(const DataPdu& d) {
    Bytes pl = d.eth;
    put_fcs(pl, 0);
    if (!d.piggyback) return mac_frame(FC_PACKET, 0, uint16_t(pl.size()), pl);
    Bytes eh = {0x13, d.piggyback->minislots, uint8_t(d.piggyback->sid >> 8), uint8_t(d.piggyback->sid)};
    return mac_frame(FC_PACKET_EHDR, uint8_t(eh.size()), uint16_t(eh.size() + pl.size()), pl, eh);
}

Bytes encode(const Frame& f) {
    return std::visit([](const auto& x) { return encode(x); }, f);
}

Err decode(const uint8_t* p, size_t n, Frame& out) {
    if (n < MAC_HDR_LEN) return Err::Short;
    uint8_t fc = p[0], parm = p[1];
    uint16_t len = uint16_t(p[2] << 8 | p[3]);
    // EHDR is only accepted on Packet PDUs, and only as one Request element.
    size_t elen = (fc & 1) ? parm : 0;
    if ((fc & 1) && fc != FC_PACKET_EHDR) return Err::Ehdr;
    if (n < MAC_HDR_LEN + elen) return Err::Short;
    size_t hdr = MAC_HDR_LEN + elen;
    uint16_t hcs = uint16_t(p[hdr - 1] << 8 | p[hdr - 2]);  // low byte first, as X.25 sends it
    if (kVerifyChecksums && crc16_x25(p, hdr - 2) != hcs) return Err::BadHcs;
    if (fc == FC_REQ) {
        if (n != MAC_HDR_LEN) return Err::BadLen;
        out = ReqFrame{len, parm};
        return Err::Ok;
    }
    if (size_t(len) != n - MAC_HDR_LEN) return Err::BadLen;  // LEN counts EHDR + PDU
    std::optional<ReqFrame> pig;
    if (elen) {
        const uint8_t* e = p + 4;
        if (elen != 4 || e[0] != 0x13) return Err::Ehdr;
        pig = ReqFrame{uint16_t(e[2] << 8 | e[3]), e[1]};
    } else if (parm != 0) {
        return Err::BadFc;  // MAC_PARM must be 0 without EHDR
    }
    const uint8_t* pl = p + hdr;
    size_t pn = n - hdr;
    if (fc == FC_PACKET || fc == FC_PACKET_EHDR) {
        if (pn < 14 + 4) return Err::Short;
        if (kVerifyChecksums && !check_fcs(pl, pn)) return Err::BadCrc;
        out = DataPdu{Bytes(pl, pl + pn - 4), pig};
        return Err::Ok;
    }
    if (fc != FC_TIMING && fc != FC_MGMT) return Err::BadFc;
    if (pn < MMM_HDR_LEN + 4) return Err::Short;
    if (kVerifyChecksums && !check_fcs(pl, pn)) return Err::BadCrc;
    Reader r(pl, pn - 4);
    Mmm m;
    m.da = r.mac();
    m.sa = r.mac();
    uint16_t msglen = r.u16();
    if (size_t(msglen) != pn - 4 - 14) return Err::BadMsgLen;
    uint8_t dsap = r.u8(), ssap = r.u8(), ctrl = r.u8();
    if (dsap != 0 || ssap != 0 || ctrl != 0x03) return Err::BadLlc;
    uint8_t ver = r.u8(), type = r.u8();
    r.u8();  // reserved / multipart
    if (uses_timing_hdr(type) != (fc == FC_TIMING)) return Err::BadFc;
    Err e;
    switch (type) {
        case T_SYNC: e = decode_as<Sync>(r, m.body); break;
        case T_UCD: e = decode_as<Ucd>(r, m.body); break;
        case T_MAP: e = decode_as<MapMsg>(r, m.body); break;
        case T_RNG_REQ: e = decode_as<RngReq>(r, m.body); break;
        case T_RNG_RSP: e = decode_as<RngRsp>(r, m.body); break;
        case T_REG_REQ_MP: e = decode_as<RegReqMp>(r, m.body); break;
        case T_REG_RSP_MP: e = decode_as<RegRspMp>(r, m.body); break;
        case T_REG_ACK: e = decode_as<RegAck>(r, m.body); break;
        case T_MDD: e = decode_as<Mdd>(r, m.body); break;
        default: return Err::UnknownType;
    }
    if (e != Err::Ok) return e;
    if (ver != version_for(type)) return Err::BadVersion;
    out = std::move(m);
    return Err::Ok;
}

}  // namespace docsis
