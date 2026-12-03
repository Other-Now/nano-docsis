// CMTS MAC core: builds MAPs, resolves contention, ranges and registers
// modems, and feeds requests to the Scheduler. Pure logic -- no sockets, no
// clock. The caller passes `now_us` and moves bytes; that keeps it testable
// and lets the same core run over UDP or inside the virtual-time harness.
#pragma once
#include <deque>
#include <map>
#include <unordered_map>
#include <vector>

#include "docsis/mmm.hpp"
#include "docsis/scheduler.hpp"
#include "docsis/shim.hpp"

namespace docsis {

struct CmtsConfig {
    Mac mac{0x00, 0x10, 0x95, 0x00, 0x00, 0x01};
    uint32_t minislot_us = 25;      // UCD minislot size 4 ticks x 6.25 us
    uint16_t map_len = 80;          // minislots per MAP (2 ms)
    uint16_t map_lead = 80;         // MAP is sent this many minislots before it starts
    uint16_t im_len = 8;            // initial-maintenance opportunity length
    uint16_t im_every = 1;          // one IM opportunity every N MAPs
    uint16_t req_min = 16;          // minimum request-region minislots per MAP
    uint16_t req_burst = 2;         // minislots per REQ opportunity
    uint16_t bytes_per_slot = 32;   // payload bytes one minislot carries (16-QAM, after FEC/guard)
    uint16_t sm_len = 4;            // station-maintenance opportunity length
    uint16_t sm_per_map = 8;        // max unicast ranging opportunities per MAP
    uint32_t sm_retry_us = 50'000;  // re-offer station maintenance if no RNG-REQ came
    uint8_t rng_bo_start = 2, rng_bo_end = 6, data_bo_start = 1, data_bo_end = 6;
    Policy policy = Policy::DRR;
    uint32_t drr_quantum = 32;
    uint32_t late_us = 4'000;       // a burst arriving later than slot end + this is dropped
    int32_t timing_ok = 32;         // |residual| below this (6.25us/64 units) -> ranged
    int8_t power_ok = 4;            // 1 dB
    uint32_t sync_us = 10'000, ucd_us = 500'000, mdd_us = 500'000;
    size_t max_map_ies = 240;
};

// Downstream output. node < 0 means broadcast to every node.
struct DsOut {
    int node;
    Bytes frame;
};

struct CmtsStats {
    uint64_t maps = 0, ds_frames = 0, us_bursts = 0;
    uint64_t decode_err = 0, late = 0, bad_slot = 0;
    uint64_t im_bursts = 0, im_collisions = 0, req_bursts = 0, req_collisions = 0;
    uint64_t rng_req = 0, rng_rsp = 0, reg_req = 0, reg_ack = 0, piggybacks = 0;
    uint64_t data_pdus = 0, data_bytes = 0, grants = 0, granted_slots = 0;
    uint64_t pending_ies = 0, ie_overflow = 0, oversize = 0, refused = 0;
};

class Cmts {
public:
    explicit Cmts(const CmtsConfig& c);

    // One upstream burst from `node`. `frame` is the DOCSIS MAC frame.
    void on_burst(int node, const Shim& s, const uint8_t* frame, size_t n, uint64_t now_us);
    // Advance time: emit MAPs/SYNC/UCD/MDD, resolve contention slots.
    void tick(uint64_t now_us);

    std::vector<DsOut>& out() { return out_; }
    const CmtsStats& stats() const { return st_; }
    uint32_t slot_at(uint64_t now_us) const { return uint32_t(now_us / cfg_.minislot_us); }
    size_t registered() const { return n_registered_; }
    size_t known_cms() const { return cms_.size(); }

    struct CmRec {
        Mac mac{};
        uint16_t sid = 0;
        int node = -1;
        enum State : uint8_t { Ranging, Ranged, RegRspSent, Registered } state = Ranging;
        uint32_t sm_tries = 0;
        uint64_t sm_due_us = 0;  // when to offer station maintenance (0 = not needed)
        uint64_t rx_bytes = 0, granted_slots = 0;
    };
    const std::unordered_map<uint16_t, CmRec>& cms() const { return cms_; }

    // Mirror of every DS/US frame for the pcap writer (optional).
    void set_tap(std::vector<Bytes>* tap) { tap_ = tap; }

private:
    struct Issued {  // a MAP we sent, kept to validate bursts against it
        uint32_t start;
        std::vector<MapIe> ies;
    };
    struct Pend {
        int node;
        Shim shim;
        Bytes frame;
    };

    void emit(int node, const Mmm& m);
    void build_map(uint64_t now_us);
    void resolve_contention(uint32_t upto_slot, uint64_t now_us);
    // Finds the IE covering `slot`; returns false if the slot was never allocated.
    bool lookup(uint32_t slot, MapIe& ie, uint32_t& ie_start, uint32_t& ie_len) const;
    void handle(int node, const Shim& s, const Frame& f, uint16_t slot_sid, uint8_t iuc, uint64_t now_us);
    void range(int node, const Shim& s, const Mmm& m, uint16_t sid, uint64_t now_us);
    uint16_t alloc_sid();

    CmtsConfig cfg_;
    Scheduler sched_;
    CmtsStats st_;
    std::vector<DsOut> out_;
    std::vector<Bytes>* tap_ = nullptr;
    std::deque<Issued> issued_;
    std::map<uint32_t, std::vector<Pend>> contention_;  // keyed by opportunity start slot
    std::unordered_map<uint16_t, CmRec> cms_;
    std::map<Mac, uint16_t> by_mac_;
    uint16_t next_sid_ = 1;
    uint32_t next_alloc_ = 0;
    uint32_t ack_time_ = 0;
    uint64_t map_index_ = 0;
    uint64_t next_sync_ = 0, next_ucd_ = 0, next_mdd_ = 0;
    size_t n_registered_ = 0;
    bool started_ = false;
};

}  // namespace docsis
