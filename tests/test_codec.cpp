#include "check.hpp"
#include "docsis/crc.hpp"
#include "docsis/mmm.hpp"
#include "docsis/sample_config.hpp"

using namespace docsis;

static const Mac CMTS{0x00, 0x10, 0x95, 0x00, 0x00, 0x01};
static const Mac CM{0x00, 0x11, 0x22, 0x00, 0x00, 0x07};

static std::vector<Frame> samples() {
    MapMsg map;
    map.alloc_start = 0xDEADBEEF;
    map.ack_time = 77;
    map.ies = {{SID_BROADCAST, IUC_INIT_MAINT, 0}, {0x123, IUC_LONG, 8}, {SID_BROADCAST, IUC_REQ, 40},
               {0, IUC_NULL, 80}, {0x124, IUC_LONG, 80}};
    RngRsp rr;
    rr.sid = 9; rr.timing_adj = -70000; rr.power_adj = -12; rr.freq_adj = 300; rr.status = RNG_SUCCESS;
    return {Mmm{MAC_ALL_CM, CMTS, Sync{0xFFFFFFFF}},
            Mmm{MAC_ALL_CM, CMTS, default_ucd(7)},
            Mmm{MAC_ALL_CM, CMTS, map},
            Mmm{MAC_ALL_CM, CMTS, default_mdd()},
            Mmm{CMTS, CM, RngReq{0, 1}},
            Mmm{CM, CMTS, rr},
            Mmm{CMTS, CM, RegReqMp{9, 1, 1, cm_reg_tlvs()}},
            Mmm{CM, CMTS, RegRspMp{9, 0, 1, 1, {}}},
            Mmm{CMTS, CM, RegAck{9, 0, {}}},
            ReqFrame{0x3FFE, 255},
            DataPdu{sample_eth(CM, 64), std::nullopt},
            DataPdu{sample_eth(CM, 1500), ReqFrame{9, 48}}};
}

TEST(crc_check_values) {
    const char* s = "123456789";
    CHECK(crc16_x25(reinterpret_cast<const uint8_t*>(s), 9) == 0x906E);      // CRC-16/X-25 check value
    CHECK(crc32_eth(reinterpret_cast<const uint8_t*>(s), 9) == 0xCBF43926);  // CRC-32 check value
}

TEST(roundtrip_every_message) {
    for (const Frame& f : samples()) {
        Bytes b = encode(f);
        Frame g;
        CHECK(decode(b, g) == Err::Ok);
        CHECK(g == f);
        CHECK(encode(g) == b);
    }
}

TEST(hcs_is_low_byte_first) {
    // Wireshark flagged the first build, which wrote the HCS big-endian:
    // the X.25 FCS is transmitted low-order byte first.
    Bytes b = encode(ReqFrame{0x101, 17});
    uint16_t c = crc16_x25(b.data(), 4);
    CHECK(b[4] == uint8_t(c) && b[5] == uint8_t(c >> 8));
}

TEST(every_truncation_is_rejected) {
    for (const Frame& f : samples()) {
        Bytes b = encode(f);
        for (size_t n = 0; n < b.size(); ++n) {
            Frame g;
            CHECK(decode(b.data(), n, g) != Err::Ok);
        }
    }
}

TEST(every_single_bit_flip_is_detected) {
    // HCS covers the header, CRC-32 covers the rest: no single-bit error passes.
    for (const Frame& f : samples()) {
        Bytes b = encode(f);
        for (size_t i = 0; i < b.size() * 8; ++i) {
            Bytes c = b;
            c[i / 8] ^= uint8_t(1u << (i % 8));
            Frame g;
            CHECK(decode(c, g) != Err::Ok);
        }
    }
}

// Re-frame a hand-edited MMM payload with a valid HCS and CRC so that the
// semantic check is the thing that fails.
static Bytes reframe(Bytes pl) {
    pl.resize(pl.size() - 4);
    uint32_t c = crc32_eth(pl.data(), pl.size());
    for (int i = 0; i < 4; ++i) pl.push_back(uint8_t(c >> (8 * i)));
    Bytes out = {FC_MGMT, 0, uint8_t(pl.size() >> 8), uint8_t(pl.size())};
    uint16_t h = crc16_x25(out.data(), 4);
    out.push_back(uint8_t(h));
    out.push_back(uint8_t(h >> 8));
    out.insert(out.end(), pl.begin(), pl.end());
    return out;
}

TEST(semantic_rejections) {
    Frame g;
    Bytes map = encode(Mmm{MAC_ALL_CM, CMTS, MapMsg{}});
    Bytes pl(map.begin() + 6, map.end());
    // payload layout: DA(6) SA(6) len(2) DSAP SSAP ctrl ver type rsvd | body
    { Bytes p = pl; p[20 + 2] = 3;  CHECK(decode(reframe(p), g) == Err::BadBody); }      // 3 IEs claimed, 0 present
    { Bytes p = pl; p[20 + 12] = 16; CHECK(decode(reframe(p), g) == Err::BadBody); }     // backoff start > 15
    { Bytes p = pl; p[17] = 4;      CHECK(decode(reframe(p), g) == Err::BadVersion); }   // MAP version 4
    { Bytes p = pl; p[16] = 0;      CHECK(decode(reframe(p), g) == Err::BadLlc); }       // control != UI
    { Bytes p = pl; p[18] = 99;     CHECK(decode(reframe(p), g) == Err::UnknownType); }
    { Bytes p = pl; p[13] ^= 1;     CHECK(decode(reframe(p), g) == Err::BadMsgLen); }
    // A TLV whose length runs past the end of the message.
    RngRsp r;
    r.sid = 1; r.status = RNG_CONTINUE;
    Bytes rsp = encode(Mmm{CM, CMTS, r});
    Bytes rp(rsp.begin() + 6, rsp.end());
    rp[20 + 3 + 1] = 200;
    CHECK(decode(reframe(rp), g) == Err::BadTlv);
    // A MAP sent with the timing header.
    Bytes t = encode(Mmm{MAC_ALL_CM, CMTS, MapMsg{}});
    t[0] = FC_TIMING;
    uint16_t h = crc16_x25(t.data(), 4);
    t[4] = uint8_t(h);
    t[5] = uint8_t(h >> 8);
    CHECK(decode(t, g) == Err::BadFc);
}

TEST(map_ie_bit_packing) {
    MapMsg m;
    m.ies = {{0x3FFF, 0xF, 0x3FFF}, {0, 0, 0}, {0x2AAA, 0x5, 0x1555}};
    Frame g;
    CHECK(decode(encode(Mmm{MAC_ALL_CM, CMTS, m}), g) == Err::Ok);
    CHECK(std::get<MapMsg>(std::get<Mmm>(g).body).ies == m.ies);
}
