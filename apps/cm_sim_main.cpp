// cm_sim: one "optical node" hosting N simulated cable modems behind one UDP
// socket. Downstream frames are decoded once and handed to every modem
// (broadcast DA) or to the one modem whose MAC matches.
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

#include "docsis/cm.hpp"
#include "docsis/sim.hpp"
#include "net.hpp"

using namespace docsis;

static volatile std::sig_atomic_t g_stop = 0;

// Node id from the pod name ("cm-sim-3" -> 3) when not given explicitly.
static int node_from_hostname() {
    char h[256] = {0};
    gethostname(h, sizeof h - 1);
    std::string s(h);
    size_t k = s.find_last_not_of("0123456789");
    return k + 1 < s.size() ? std::atoi(s.c_str() + k + 1) : 0;
}

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    uint16_t port = 6969;
    size_t n = 100;
    int node_id = -1;
    uint64_t seed = 1;
    double run_s = 0, traffic_s = 0, max_wait_s = 300;
    size_t heavy = 0;
    uint16_t heavy_bytes = 512, light_bytes = 128;
    uint32_t light_gap_ms = 100;
    for (int i = 1; i < argc; ++i) {
        auto a = [&](const char* k) { return std::strcmp(argv[i], k) == 0 && i + 1 < argc; };
        if (a("--cmts")) {
            std::string v = argv[++i];
            size_t c = v.rfind(':');
            host = v.substr(0, c);
            if (c != std::string::npos) port = uint16_t(std::atoi(v.c_str() + c + 1));
        } else if (a("--cms")) n = std::strtoul(argv[++i], nullptr, 10);
        else if (a("--node")) node_id = std::atoi(argv[++i]);
        else if (a("--seed")) seed = std::strtoull(argv[++i], nullptr, 10);
        else if (a("--run-s")) run_s = std::atof(argv[++i]);
        else if (a("--max-wait-s")) max_wait_s = std::atof(argv[++i]);
        else if (a("--traffic-s")) traffic_s = std::atof(argv[++i]);
        else if (a("--heavy")) heavy = std::strtoul(argv[++i], nullptr, 10);
        else if (a("--heavy-bytes")) heavy_bytes = uint16_t(std::atoi(argv[++i]));
        else if (a("--light-bytes")) light_bytes = uint16_t(std::atoi(argv[++i]));
        else if (a("--light-gap-ms")) light_gap_ms = uint32_t(std::atoi(argv[++i]));
        else {
            std::fprintf(stderr, "cm_sim [--cmts host:port] [--cms N] [--node ID] [--seed S] [--run-s S]\n"
                                 "       [--max-wait-s S] [--traffic-s S --heavy N --heavy-bytes B]\n"
                                 "       [--light-bytes B] [--light-gap-ms MS]\n");
            return 2;
        }
    }
    if (node_id < 0) {  // Kubernetes Indexed Job gives each pod an index; else parse the hostname
        const char* ix = std::getenv("JOB_COMPLETION_INDEX");
        node_id = ix ? std::atoi(ix) + 1 : node_from_hostname();
    }
    std::signal(SIGINT, [](int) { g_stop = 1; });
    std::signal(SIGTERM, [](int) { g_stop = 1; });

    net::Addr cmts_addr;
    // In Kubernetes the Service name may not resolve for the first moments.
    for (int t = 0; !net::resolve(host, port, cmts_addr); ++t) {
        if (t > 60 || g_stop) { std::fprintf(stderr, "cm_sim: cannot resolve %s\n", host.c_str()); return 1; }
        sleep(1);
    }
    net::Udp udp;
    if (!udp.bind(0)) { std::perror("bind"); return 1; }

    std::mt19937_64 rng(seed * 1000003u + uint64_t(node_id));
    std::vector<Cm> cms;
    std::unordered_map<uint64_t, size_t> by_mac;
    auto key = [](const Mac& m) { uint64_t k = 0; for (uint8_t b : m) k = k << 8 | b; return k; };
    cms.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        CmConfig cc;
        cc.mac = Mac{0x00, 0x11, 0x22, uint8_t(node_id), uint8_t((i + 1) >> 8), uint8_t(i + 1)};
        cc.seed = rng();
        cc.timing0 = int32_t(rng() % 4001) - 2000;
        cc.power0 = int8_t(int(rng() % 41) - 20);
        if (i < heavy) { cc.traffic = Traffic::Heavy; cc.pkt_bytes = heavy_bytes; }
        else { cc.traffic = Traffic::Light; cc.pkt_bytes = light_bytes; cc.light_gap_us = light_gap_ms * 1000; }
        cms.emplace_back(cc);
        cms.back().set_traffic(false);
        by_mac[key(cc.mac)] = i;
    }
    std::fprintf(stderr, "cm_sim: node %d, %zu modems -> %s:%u\n", node_id, n, host.c_str(), port);

    const uint64_t t0 = net::now_us();
    uint64_t last_hello = 0, first_ds = 0, all_reg = 0, traffic_end = 0, next_tick = 0;
    uint64_t ds_frames = 0, ds_bad = 0;
    std::vector<uint8_t> buf(4096);
    Bytes dgram;
    auto flush = [&](Cm& cm) {
        for (auto& b : cm.out()) {
            dgram.clear();
            put_shim(dgram, b.shim);
            dgram.insert(dgram.end(), b.frame.begin(), b.frame.end());
            udp.send(cmts_addr, dgram);
        }
        cm.out().clear();
    };
    while (!g_stop) {
        uint64_t now = net::now_us() - t0 + 1;
        if (!first_ds && now - last_hello > 100'000) {
            Bytes h;
            put_shim(h, Shim{SHIM_HELLO, 0, 0, 0});
            udp.send(cmts_addr, h);
            last_hello = now;
        }
        net::Addr from;
        long r = udp.recv(buf.data(), buf.size(), from, 200);
        while (r >= 0) {
            Shim s;
            Frame f;
            now = net::now_us() - t0 + 1;
            if (get_shim(buf.data(), size_t(r), s) && s.kind == SHIM_DS) {
                if (!first_ds) first_ds = now;
                ++ds_frames;
                if (decode(buf.data() + SHIM_LEN, size_t(r) - SHIM_LEN, f) != Err::Ok) { ++ds_bad; }
                else if (const Mmm* m = std::get_if<Mmm>(&f); m && m->da != MAC_ALL_CM) {
                    auto it = by_mac.find(key(m->da));
                    if (it != by_mac.end()) { cms[it->second].on_ds(f, now); flush(cms[it->second]); }
                } else {
                    for (auto& cm : cms) { cm.on_ds(f, now); flush(cm); }
                }
            }
            r = udp.try_recv(buf.data(), buf.size(), from);
        }
        now = net::now_us() - t0 + 1;
        if (now >= next_tick) {  // timers and traffic need ~1 ms resolution
            for (auto& cm : cms) { cm.tick(now); flush(cm); }
            next_tick = now + 1000;
        }
        if (!all_reg && std::all_of(cms.begin(), cms.end(), [](const Cm& c) { return c.stats().t_registered; })) {
            all_reg = now;
            std::fprintf(stderr, "cm_sim: all %zu registered %.3f s after power-on\n", n, double(now) / 1e6);
            if (traffic_s > 0) {
                traffic_end = now + uint64_t(traffic_s * 1e6);
                for (auto& cm : cms) { cm.stats().grant_lat_us.clear(); cm.stats().access_us.clear(); cm.set_traffic(true); }
            } else if (run_s <= 0) {
                break;
            }
        }
        if (traffic_end && now >= traffic_end) break;
        if (run_s > 0 && double(now) / 1e6 > run_s) break;
        if (!all_reg && double(now) / 1e6 > max_wait_s) break;
    }
    std::vector<uint32_t> reg, glat_l, glat_h, acc_l;
    uint64_t t3 = 0, resets = 0, req_coll = 0, bytes = 0;
    for (size_t i = 0; i < cms.size(); ++i) {
        const auto& s = cms[i].stats();
        if (s.t_registered) reg.push_back(uint32_t((s.t_registered - s.t_start) / 1000));
        t3 += s.t3_timeouts; resets += s.resets; req_coll += s.req_collisions; bytes += s.data_bytes;
        auto& g = i < heavy ? glat_h : glat_l;
        g.insert(g.end(), s.grant_lat_us.begin(), s.grant_lat_us.end());
        if (i >= heavy) acc_l.insert(acc_l.end(), s.access_us.begin(), s.access_us.end());
    }
    std::printf("{\"node\":%d,\"cms\":%zu,\"registered\":%zu,\"t_all_registered_ms\":%llu,\"reg_ms_p50\":%u,"
                "\"reg_ms_p99\":%u,\"reg_ms_max\":%u,\"t3_timeouts\":%llu,\"resets\":%llu,\"req_collisions\":%llu,"
                "\"ds_frames\":%llu,\"ds_decode_err\":%llu,\"data_bytes\":%llu,\"light_grant_us_p50\":%u,"
                "\"light_grant_us_p99\":%u,\"heavy_grant_us_p50\":%u,\"heavy_grant_us_p99\":%u,"
                "\"light_access_us_p50\":%u,\"light_access_us_p99\":%u,\"send_errors\":%llu}\n",
                node_id, n, reg.size(), (unsigned long long)(all_reg / 1000), pct(reg, 50), pct(reg, 99),
                pct(reg, 100), (unsigned long long)t3, (unsigned long long)resets, (unsigned long long)req_coll,
                (unsigned long long)ds_frames, (unsigned long long)ds_bad, (unsigned long long)bytes,
                pct(glat_l, 50), pct(glat_l, 99), pct(glat_h, 50), pct(glat_h, 99), pct(acc_l, 50),
                pct(acc_l, 99), (unsigned long long)udp.send_errors);
    return reg.size() == n ? 0 : 1;
}
