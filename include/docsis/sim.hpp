// Virtual-time harness: one Cmts + N Cm cores in one process, a fixed time
// step, every frame encoded to bytes and decoded again on the far side (so
// the codec is on the path exactly as in the UDP build). Deterministic for a
// given seed -- used by the tests and by the parameter sweeps.
#pragma once
#include <string>

#include "docsis/cm.hpp"
#include "docsis/cmts.hpp"

namespace docsis {

struct SimConfig {
    CmtsConfig cmts;
    size_t n_cms = 100;
    uint64_t seed = 1;
    uint64_t step_us = 250;
    uint64_t until_us = 60'000'000;
    uint64_t power_on_spread_us = 0;  // CMs power on uniformly over this window
    bool stop_when_registered = true;
    uint64_t traffic_us = 0;          // after all register, run traffic this long
    size_t n_heavy = 0;               // the first n_heavy CMs are always backlogged
    std::vector<uint16_t> heavy_bytes{512};  // cycled over heavy CMs
    uint16_t light_bytes = 128;
    uint32_t light_gap_us = 20'000;
    bool piggyback = true;
    std::string pcap;                 // write every frame here if set
};

struct SimResult {
    size_t registered = 0;
    uint64_t t_all_registered_us = 0;   // 0 if not everyone made it
    std::vector<uint32_t> reg_ms;       // per-CM power-on -> REG-ACK sent
    CmtsStats cmts;
    uint64_t cm_t3 = 0, cm_resets = 0, cm_init_tx = 0, cm_req_tx = 0, cm_req_coll = 0, cm_pig = 0;
    // traffic phase
    double jain_heavy = 0;              // Jain index over heavy CMs' bytes
    std::vector<uint64_t> heavy_bytes_rx;
    std::vector<uint32_t> light_grant_lat_us, heavy_grant_lat_us, light_access_us;
    uint64_t pcap_frames = 0;
};

SimResult run_sim(const SimConfig& c);
std::string to_json(const SimConfig& c, const SimResult& r);

uint32_t pct(std::vector<uint32_t> v, double p);
double jain(const std::vector<double>& x);

}  // namespace docsis
