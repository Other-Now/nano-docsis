// Cable-modem MAC core: descriptor acquisition, initial + station ranging,
// registration, and the request/grant engine (contention with truncated
// binary exponential backoff, piggybacked requests). Pure logic, like Cmts.
#pragma once
#include <cstdint>
#include <deque>
#include <random>
#include <vector>

#include "docsis/mmm.hpp"
#include "docsis/shim.hpp"

namespace docsis {

enum class Traffic { None, Heavy, Light };

struct CmConfig {
    Mac mac{};
    uint64_t seed = 1;
    int32_t timing0 = 0;           // true round-trip timing error before ranging (6.25us/64 units)
    int8_t power0 = 0;             // true power error before ranging (1/4 dB)
    int32_t timing_noise = 40;     // per-burst jitter added to the residual
    uint32_t t3_us = 200'000;      // ranging response timeout
    uint32_t t6_us = 3'000'000;    // registration response timeout
    uint32_t pig_timeout_us = 100'000;
    uint16_t req_burst = 2;        // minislots per REQ opportunity (must match the CMTS)
    uint16_t bytes_per_slot = 32;
    Traffic traffic = Traffic::None;
    uint16_t pkt_bytes = 512;      // Ethernet frame size for generated traffic
    uint32_t light_gap_us = 20'000;
    bool piggyback = true;
    size_t qcap = 32;
};

struct UsBurst {
    Shim shim;
    Bytes frame;
};

struct CmStats {
    uint64_t t_start = 0, t_ranged = 0, t_registered = 0;
    uint32_t init_rng_tx = 0, t3_timeouts = 0, resets = 0;
    uint32_t req_tx = 0, req_collisions = 0, pig_tx = 0, grants = 0, drops = 0;
    uint64_t data_frames = 0, data_bytes = 0;
    std::vector<uint32_t> grant_lat_us;   // successful request -> grant seen (data, operational)
    std::vector<uint32_t> access_us;      // frame queued -> frame granted (data, operational)
};

class Cm {
public:
    enum State { WaitDesc, InitRanging, StationRanging, Ranged, WaitRegRsp, Operational };

    explicit Cm(const CmConfig& c);
    void on_ds(const Frame& f, uint64_t now_us);
    void tick(uint64_t now_us);
    std::vector<UsBurst>& out() { return out_; }
    State state() const { return st_; }
    uint16_t sid() const { return sid_; }
    const Mac& mac() const { return cfg_.mac; }
    const CmStats& stats() const { return stats_; }
    CmStats& stats() { return stats_; }
    // Generated traffic runs only while enabled (the harness turns it on once
    // every modem is registered, so registration is measured on a quiet plant).
    void set_traffic(bool on) { traffic_on_ = on; }
    bool wants(const Mac& da) const { return da == cfg_.mac || da == MAC_ALL_CM; }

private:
    struct Tx {
        Frame frame;
        uint64_t t_enq;
    };
    enum ReqState { Idle, Contending, Outstanding };

    void on_map(const MapMsg& m, uint64_t now_us);
    void on_rng_rsp(const RngRsp& r, uint64_t now_us);
    void send(uint32_t slot, const Frame& f);
    void transmit(uint32_t slot, uint16_t len, uint64_t now_us);
    uint16_t slots_for(const Frame& f) const;
    void start_contention(uint8_t w);
    void reset();
    void enqueue(Frame f, uint64_t now_us);

    CmConfig cfg_;
    std::mt19937_64 rng_;
    std::vector<UsBurst> out_;
    CmStats stats_;
    State st_ = WaitDesc;
    bool have_sync_ = false, have_ucd_ = false, have_mdd_ = false;
    uint16_t sid_ = 0;
    Mac cmts_mac_{};
    int32_t adj_timing_ = 0;
    int32_t adj_power_ = 0;
    // ranging
    uint8_t rng_w_ = 0, rng_end_ = 0;
    bool rng_pick_ = true, rng_waiting_ = false;
    uint32_t rng_k_ = 0;
    uint32_t rng_tries_ = 0, reg_tries_ = 0;
    uint64_t t3_ = 0, t6_ = 0;
    // request engine
    std::deque<Tx> q_;
    ReqState rs_ = Idle;
    bool req_contention_ = false;
    uint8_t data_w_ = 0, data_end_ = 0;
    uint32_t data_k_ = 0, req_tries_ = 0, req_slot_ = 0;
    uint64_t t_req_ = 0, pig_deadline_ = 0;
    uint64_t next_light_ = 0;
    bool traffic_on_ = true;
};

}  // namespace docsis
