// DOCSIS MAC frames and MAC Management Messages (MULPI 6.2 / 6.4).
//
// Scope: the DOCSIS 3.0-style messages a single-channel CM needs to come
// online -- SYNC, UCD (type 2), MAP (v1), RNG-REQ / RNG-RSP,
// REG-REQ-MP / REG-RSP-MP / REG-ACK, MDD -- plus the REQ frame and the
// Packet PDU. No EHDR, no BPI, no bonding, no OFDMA.
#pragma once
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "docsis/bytes.hpp"

namespace docsis {

// Frame Control bytes (FC_TYPE<<6 | FC_PARM<<1 | EHDR_ON). Table 6.
constexpr uint8_t FC_PACKET = 0x00;  // 00 00000 0  Packet PDU
constexpr uint8_t FC_PACKET_EHDR = 0x01;  // Packet PDU with EHDR_ON
constexpr uint8_t FC_TIMING = 0xC0;  // 11 00000 0  Timing header (SYNC, RNG-REQ)
constexpr uint8_t FC_MGMT = 0xC2;    // 11 00001 0  Management header
constexpr uint8_t FC_REQ = 0xC4;     // 11 00010 0  Request frame

constexpr size_t MAC_HDR_LEN = 6;    // FC, MAC_PARM, LEN, HCS
constexpr size_t MMM_HDR_LEN = 20;   // DA, SA, msglen, DSAP, SSAP, ctrl, ver, type, rsvd

// MAC Management Message types (Table 26) used here.
enum MsgType : uint8_t {
    T_SYNC = 1, T_UCD = 2, T_MAP = 3, T_RNG_REQ = 4, T_RNG_RSP = 5,
    T_REG_ACK = 14, T_MDD = 33, T_REG_REQ_MP = 44, T_REG_RSP_MP = 45,
};

// Interval Usage Codes (Table 32).
enum Iuc : uint8_t { IUC_REQ = 1, IUC_INIT_MAINT = 3, IUC_STATION_MAINT = 4, IUC_SHORT = 5, IUC_LONG = 6, IUC_NULL = 7 };

constexpr uint16_t SID_BROADCAST = 0x3FFF;
constexpr uint16_t SID_INIT = 0;  // initialization SID used in broadcast initial maintenance

// Ranging status values (RNG-RSP TLV 5).
enum RngStatus : uint8_t { RNG_CONTINUE = 1, RNG_ABORT = 2, RNG_SUCCESS = 3 };

// The DOCSIS management multicast address (Annex A): 01-E0-2F-00-00-01.
constexpr Mac MAC_ALL_CM = {0x01, 0xE0, 0x2F, 0x00, 0x00, 0x01};

struct Sync {
    uint32_t timestamp = 0;  // 10.24 MHz counter
    bool operator==(const Sync&) const = default;
};

struct BurstDesc {
    uint8_t iuc = 0;
    uint8_t modulation = 1;      // 1 = QPSK, 2 = 16-QAM
    uint16_t preamble_len = 64;  // bits
    uint8_t fec_t = 0;           // FEC error-correction bytes
    uint8_t fec_k = 16;          // FEC codeword information bytes
    uint8_t max_burst = 0;       // minislots, 0 = unlimited
    uint8_t guard = 8;           // symbols
    bool operator==(const BurstDesc&) const = default;
};

struct Ucd {
    uint8_t us_ch = 1, ccc = 1, minislot_size = 4, ds_ch = 1;  // minislot_size in 6.25 us ticks
    uint8_t mod_rate = 32;       // TLV 1, multiples of 160 ksym/s (32 -> 5.12 Msym/s)
    uint32_t freq_hz = 30'000'000;
    Bytes preamble;              // TLV 3
    std::vector<BurstDesc> bursts;
    bool operator==(const Ucd&) const = default;
};

struct MapIe {
    uint16_t sid = 0;   // 14 bits
    uint8_t iuc = 0;    // 4 bits
    uint16_t offset = 0;  // 14 bits, minislots from alloc_start
    bool operator==(const MapIe&) const = default;
};

struct MapMsg {
    uint8_t us_ch = 1, ucd_count = 1;
    uint32_t alloc_start = 0, ack_time = 0;  // minislots since CMTS init
    uint8_t rng_bo_start = 0, rng_bo_end = 4, data_bo_start = 0, data_bo_end = 4;
    std::vector<MapIe> ies;  // includes the Null IE and any trailing grant-pending IEs
    bool operator==(const MapMsg&) const = default;
};

struct RngReq {
    uint16_t sid = 0;
    uint8_t ds_ch = 1;
    bool operator==(const RngReq&) const = default;
};

struct RngRsp {
    uint16_t sid = 0;
    uint8_t us_ch = 1;
    std::optional<int32_t> timing_adj;  // TLV 1, units of 6.25us/64
    std::optional<int8_t> power_adj;    // TLV 2, 1/4 dB
    std::optional<int16_t> freq_adj;    // TLV 3, Hz
    std::optional<uint8_t> status;      // TLV 5
    bool operator==(const RngRsp&) const = default;
};

struct RegReqMp {
    uint16_t sid = 0;
    uint8_t nfrag = 1, seq = 1;
    Bytes tlvs;  // config-file style TLVs, structure-validated on decode
    bool operator==(const RegReqMp&) const = default;
};

struct RegRspMp {
    uint16_t sid = 0;
    uint8_t response = 0;  // confirmation code, 0 = OK
    uint8_t nfrag = 1, seq = 1;
    Bytes tlvs;
    bool operator==(const RegRspMp&) const = default;
};

struct RegAck {
    uint16_t sid = 0;
    uint8_t response = 0;
    Bytes tlvs;
    bool operator==(const RegAck&) const = default;
};

struct DsChan {
    uint8_t id = 1;
    uint32_t freq_hz = 0;
    bool primary = true;
    bool operator==(const DsChan&) const = default;
};

struct Mdd {
    uint8_t ccc = 1, nfrag = 1, seq = 1, dcid = 1;
    std::vector<DsChan> ds_chans;  // TLV 1 Downstream Active Channel List
    bool operator==(const Mdd&) const = default;
};

using Body = std::variant<Sync, Ucd, MapMsg, RngReq, RngRsp, RegReqMp, RegRspMp, RegAck, Mdd>;

struct Mmm {
    Mac da{}, sa{};
    Body body;
    bool operator==(const Mmm&) const = default;
};

struct ReqFrame {
    uint16_t sid = 0;
    uint8_t minislots = 0;
    bool operator==(const ReqFrame&) const = default;
};

struct DataPdu {
    Bytes eth;  // Ethernet frame without FCS; the FCS is added/verified by the codec
    // Piggybacked bandwidth request carried in the EHDR Request element
    // (EH_TYPE 1, EH_LEN 3: minislots, SID). MULPI 6.2.6.
    std::optional<ReqFrame> piggyback;
    bool operator==(const DataPdu&) const = default;
};

using Frame = std::variant<Mmm, ReqFrame, DataPdu>;

enum class Err {
    Ok, Short, BadHcs, BadLen, Ehdr, BadFc, BadLlc, BadMsgLen, BadCrc,
    UnknownType, BadVersion, BadBody, BadTlv,
};
const char* err_str(Err e);

// Encoders return a complete DOCSIS MAC frame (header + HCS + payload).
Bytes encode(const Mmm& m);
Bytes encode(const ReqFrame& r);
Bytes encode(const DataPdu& d);
Bytes encode(const Frame& f);

// Strict decoder. Never reads out of bounds; returns the first error found.
Err decode(const uint8_t* p, size_t n, Frame& out);
inline Err decode(const Bytes& b, Frame& out) { return decode(b.data(), b.size(), out); }

// Validates a run of 1-byte-type/1-byte-length TLVs (no nesting check).
bool tlvs_well_formed(const uint8_t* p, size_t n);

uint8_t msg_type(const Body& b);
uint8_t msg_version(const Body& b);
const char* msg_name(uint8_t type);

}  // namespace docsis
