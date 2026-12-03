#include "docsis/sim.hpp"

#include <algorithm>
#include <memory>
#include <random>
#include <sstream>

#include "docsis/pcap.hpp"

namespace docsis {

uint32_t pct(std::vector<uint32_t> v, double p) {
    if (v.empty()) return 0;
    size_t k = std::min(v.size() - 1, size_t(p / 100.0 * double(v.size())));
    std::nth_element(v.begin(), v.begin() + long(k), v.end());
    return v[k];
}

double jain(const std::vector<double>& x) {
    double s = 0, s2 = 0;
    for (double v : x) { s += v; s2 += v * v; }
    return x.empty() || s2 == 0 ? 0 : s * s / (double(x.size()) * s2);
}

Mac cm_mac(size_t i) {
    return Mac{0x00, 0x11, 0x22, uint8_t(i >> 16), uint8_t(i >> 8), uint8_t(i)};
}
size_t cm_index(const Mac& m) { return (size_t(m[3]) << 16 | size_t(m[4]) << 8 | m[5]) - 1; }

SimResult run_sim(const SimConfig& c) {
    SimResult r;
    Cmts cmts(c.cmts);
    std::vector<Bytes> tap;
    std::unique_ptr<PcapWriter> pw;
    if (!c.pcap.empty()) {
        pw = std::make_unique<PcapWriter>(c.pcap.c_str());
        cmts.set_tap(&tap);
    }
    std::mt19937_64 rng(c.seed);
    std::vector<Cm> cms;
    std::vector<uint64_t> on_at(c.n_cms);
    cms.reserve(c.n_cms);
    for (size_t i = 0; i < c.n_cms; ++i) {
        CmConfig cc;
        cc.mac = cm_mac(i + 1);
        cc.seed = rng();
        cc.timing0 = int32_t(rng() % 4001) - 2000;
        cc.power0 = int8_t(int(rng() % 41) - 20);
        cc.req_burst = c.cmts.req_burst;
        cc.piggyback = c.piggyback;
        if (i < c.n_heavy) {
            cc.traffic = Traffic::Heavy;
            cc.pkt_bytes = c.heavy_bytes[i % c.heavy_bytes.size()];
        } else if (c.traffic_us) {
            cc.traffic = Traffic::Light;
            cc.pkt_bytes = c.light_bytes;
            cc.light_gap_us = c.light_gap_us;
        }
        cc.bytes_per_slot = c.cmts.bytes_per_slot;
        cms.emplace_back(cc);
        cms.back().set_traffic(false);
        on_at[i] = c.power_on_spread_us ? rng() % c.power_on_spread_us : 0;
    }
    uint64_t traffic_end = 0;
    std::vector<uint64_t> rx_at_traffic_start;
    for (uint64_t now = c.step_us; now <= c.until_us; now += c.step_us) {
        cmts.tick(now);
        for (auto& o : cmts.out()) {
            Frame f;
            if (decode(o.frame, f) != Err::Ok) continue;
            if (o.node >= 0) {
                if (now >= on_at[size_t(o.node)]) cms[size_t(o.node)].on_ds(f, now);
            } else {
                for (size_t i = 0; i < cms.size(); ++i)
                    if (now >= on_at[i]) cms[i].on_ds(f, now);
            }
        }
        cmts.out().clear();
        for (size_t i = 0; i < cms.size(); ++i) {
            if (now < on_at[i]) continue;
            cms[i].tick(now);
            for (auto& b : cms[i].out()) cmts.on_burst(int(i), b.shim, b.frame.data(), b.frame.size(), now);
            cms[i].out().clear();
        }
        if (pw) { for (auto& b : tap) pw->write(b); tap.clear(); }
        if (!r.t_all_registered_us && cmts.registered() == c.n_cms) {
            r.t_all_registered_us = now;
            if (c.traffic_us) {
                traffic_end = now + c.traffic_us;
                // Reset per-CM latency samples so only the traffic phase counts.
                for (auto& cm : cms) {
                    cm.stats().grant_lat_us.clear();
                    cm.stats().access_us.clear();
                    cm.set_traffic(true);
                }
                rx_at_traffic_start.assign(c.n_cms, 0);
                for (const auto& kv : cmts.cms()) rx_at_traffic_start[cm_index(kv.second.mac)] = kv.second.rx_bytes;
            } else if (c.stop_when_registered) {
                break;
            }
        }
        if (traffic_end && now >= traffic_end) break;
    }
    r.registered = cmts.registered();
    r.cmts = cmts.stats();
    for (size_t i = 0; i < cms.size(); ++i) {
        const auto& s = cms[i].stats();
        if (s.t_registered) r.reg_ms.push_back(uint32_t((s.t_registered - s.t_start) / 1000));
        r.cm_t3 += s.t3_timeouts;
        r.cm_resets += s.resets;
        r.cm_init_tx += s.init_rng_tx;
        r.cm_req_tx += s.req_tx;
        r.cm_req_coll += s.req_collisions;
        r.cm_pig += s.pig_tx;
    }
    if (traffic_end) {
        std::vector<double> hb;
        for (const auto& kv : cmts.cms()) {
            const auto& rec = kv.second;
            {
                size_t i = cm_index(rec.mac);
                uint64_t got = rec.rx_bytes - rx_at_traffic_start[i];
                if (i < c.n_heavy) { hb.push_back(double(got)); r.heavy_bytes_rx.push_back(got); }
                auto& src = cms[i].stats();
                auto& dst = i < c.n_heavy ? r.heavy_grant_lat_us : r.light_grant_lat_us;
                dst.insert(dst.end(), src.grant_lat_us.begin(), src.grant_lat_us.end());
                if (i >= c.n_heavy) r.light_access_us.insert(r.light_access_us.end(), src.access_us.begin(), src.access_us.end());
            }
        }
        r.jain_heavy = jain(hb);
    }
    if (pw) r.pcap_frames = pw->count();
    return r;
}

std::string to_json(const SimConfig& c, const SimResult& r) {
    std::ostringstream o;
    o << "{\"n_cms\":" << c.n_cms << ",\"seed\":" << c.seed
      << ",\"policy\":\"" << (c.cmts.policy == Policy::DRR ? "drr" : "fcfs") << "\""
      << ",\"rng_bo\":[" << int(c.cmts.rng_bo_start) << "," << int(c.cmts.rng_bo_end) << "]"
      << ",\"quantum\":" << c.cmts.drr_quantum << ",\"im_every\":" << c.cmts.im_every
      << ",\"registered\":" << r.registered
      << ",\"t_all_registered_ms\":" << r.t_all_registered_us / 1000
      << ",\"reg_ms_p50\":" << pct(r.reg_ms, 50) << ",\"reg_ms_p99\":" << pct(r.reg_ms, 99)
      << ",\"reg_ms_max\":" << pct(r.reg_ms, 100)
      << ",\"im_bursts\":" << r.cmts.im_bursts << ",\"im_collisions\":" << r.cmts.im_collisions
      << ",\"req_bursts\":" << r.cmts.req_bursts << ",\"req_collisions\":" << r.cmts.req_collisions
      << ",\"cm_t3\":" << r.cm_t3 << ",\"cm_resets\":" << r.cm_resets
      << ",\"late\":" << r.cmts.late << ",\"bad_slot\":" << r.cmts.bad_slot
      << ",\"decode_err\":" << r.cmts.decode_err << ",\"ie_overflow\":" << r.cmts.ie_overflow
      << ",\"oversize\":" << r.cmts.oversize << ",\"refused\":" << r.cmts.refused;
    if (c.traffic_us) {
        o << ",\"jain_heavy\":" << r.jain_heavy << ",\"heavy_bytes\":[";
        for (size_t i = 0; i < r.heavy_bytes_rx.size(); ++i) o << (i ? "," : "") << r.heavy_bytes_rx[i];
        o << "],\"light_grant_us_p50\":" << pct(r.light_grant_lat_us, 50)
          << ",\"light_grant_us_p99\":" << pct(r.light_grant_lat_us, 99)
          << ",\"heavy_grant_us_p50\":" << pct(r.heavy_grant_lat_us, 50)
          << ",\"heavy_grant_us_p99\":" << pct(r.heavy_grant_lat_us, 99)
          << ",\"light_access_us_p50\":" << pct(r.light_access_us, 50)
          << ",\"light_access_us_p99\":" << pct(r.light_access_us, 99)
          << ",\"piggybacks\":" << r.cmts.piggybacks << ",\"grants\":" << r.cmts.grants
          << ",\"granted_slots\":" << r.cmts.granted_slots << ",\"maps\":" << r.cmts.maps;
    }
    if (r.pcap_frames) o << ",\"pcap_frames\":" << r.pcap_frames;
    o << "}";
    return o.str();
}

}  // namespace docsis
