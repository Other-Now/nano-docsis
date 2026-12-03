// cmts: the CMTS MAC core on a UDP socket. Optical nodes (cm_sim processes)
// attach by sending HELLO; every downstream frame is fanned out to the nodes
// (the downstream is a broadcast medium) and each node demuxes by DA.
#include <csignal>
#include <memory>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "docsis/cmts.hpp"
#include "docsis/pcap.hpp"
#include "net.hpp"

using namespace docsis;

static volatile std::sig_atomic_t g_stop = 0;

int main(int argc, char** argv) {
    CmtsConfig cfg;
    uint16_t port = 6969;
    std::string pcap;
    double duration_s = 0;
    size_t expect = 0;
    for (int i = 1; i < argc; ++i) {
        auto a = [&](const char* k) { return std::strcmp(argv[i], k) == 0 && i + 1 < argc; };
        if (a("--port")) port = uint16_t(std::atoi(argv[++i]));
        else if (a("--pcap")) pcap = argv[++i];
        else if (a("--duration-s")) duration_s = std::atof(argv[++i]);
        else if (a("--expect")) expect = std::strtoul(argv[++i], nullptr, 10);
        else if (a("--rng-bo")) std::sscanf(argv[++i], "%hhu,%hhu", &cfg.rng_bo_start, &cfg.rng_bo_end);
        else if (a("--data-bo")) std::sscanf(argv[++i], "%hhu,%hhu", &cfg.data_bo_start, &cfg.data_bo_end);
        else if (a("--policy")) cfg.policy = std::strcmp(argv[++i], "fcfs") == 0 ? Policy::FCFS : Policy::DRR;
        else if (a("--quantum")) cfg.drr_quantum = uint32_t(std::atoi(argv[++i]));
        else {
            std::fprintf(stderr, "cmts [--port P] [--pcap F] [--duration-s S] [--expect N] [--rng-bo A,B]\n"
                                 "     [--data-bo A,B] [--policy drr|fcfs] [--quantum Q]\n");
            return 2;
        }
    }
    std::signal(SIGINT, [](int) { g_stop = 1; });
    std::signal(SIGTERM, [](int) { g_stop = 1; });

    net::Udp udp;
    if (!udp.bind(port)) { std::perror("bind"); return 1; }
    Cmts cmts(cfg);
    std::vector<Bytes> tap;
    std::unique_ptr<PcapWriter> pw;
    if (!pcap.empty()) { pw = std::make_unique<PcapWriter>(pcap.c_str()); cmts.set_tap(&tap); }
    std::vector<net::Addr> nodes;
    std::fprintf(stderr, "cmts: listening on udp/%u\n", port);

    const uint64_t t0 = net::now_us();
    uint64_t next_report = t0 + 1'000'000, all_reg_us = 0, first_node_us = 0;
    std::vector<uint8_t> buf(4096);
    Bytes dgram;
    while (!g_stop) {
        uint64_t now = net::now_us() - t0 + 1;
        net::Addr from;
        long n = udp.recv(buf.data(), buf.size(), from, 200);
        while (n >= 0) {
            Shim s;
            if (get_shim(buf.data(), size_t(n), s)) {
                int node = -1;
                for (size_t k = 0; k < nodes.size(); ++k) if (nodes[k] == from) node = int(k);
                if (node < 0) {
                    nodes.push_back(from);
                    node = int(nodes.size() - 1);
                    if (!first_node_us) first_node_us = now;
                    std::fprintf(stderr, "cmts: node %d attached\n", node);
                }
                if (s.kind == SHIM_US)
                    cmts.on_burst(node, s, buf.data() + SHIM_LEN, size_t(n) - SHIM_LEN, net::now_us() - t0 + 1);
            }
            n = udp.try_recv(buf.data(), buf.size(), from);
        }
        now = net::now_us() - t0 + 1;
        if (!nodes.empty()) cmts.tick(now);  // the plant is dark until a node is attached
        Shim ds;
        ds.kind = SHIM_DS;
        ds.slot = cmts.slot_at(now);
        for (auto& o : cmts.out()) {
            dgram.clear();
            put_shim(dgram, ds);
            dgram.insert(dgram.end(), o.frame.begin(), o.frame.end());
            if (o.node >= 0) udp.send(nodes[size_t(o.node)], dgram);
            else for (auto& a : nodes) udp.send(a, dgram);
        }
        cmts.out().clear();
        if (pw) { for (auto& b : tap) pw->write(b); tap.clear(); }
        if (expect && !all_reg_us && cmts.registered() >= expect) {
            all_reg_us = now;
            std::fprintf(stderr, "cmts: %zu modems registered %.3f s after the first node attached\n",
                         cmts.registered(), double(now - first_node_us) / 1e6);
        }
        if (now + t0 >= next_report) {
            const auto& st = cmts.stats();
            std::fprintf(stderr, "cmts: t=%.0fs nodes=%zu known=%zu registered=%zu im_coll=%llu req_coll=%llu late=%llu\n",
                         double(now) / 1e6, nodes.size(), cmts.known_cms(), cmts.registered(),
                         (unsigned long long)st.im_collisions, (unsigned long long)st.req_collisions,
                         (unsigned long long)st.late);
            next_report += 1'000'000;
        }
        if (duration_s > 0 && double(now) / 1e6 > duration_s) break;
    }
    const auto& st = cmts.stats();
    std::printf("{\"registered\":%zu,\"known\":%zu,\"t_all_registered_ms\":%llu,\"maps\":%llu,\"ds_frames\":%llu,"
                "\"us_bursts\":%llu,\"im_bursts\":%llu,\"im_collisions\":%llu,\"req_bursts\":%llu,"
                "\"req_collisions\":%llu,\"late\":%llu,\"bad_slot\":%llu,\"decode_err\":%llu,\"oversize\":%llu,"
                "\"data_pdus\":%llu,\"piggybacks\":%llu,\"send_errors\":%llu,\"pcap_frames\":%llu}\n",
                cmts.registered(), cmts.known_cms(),
                (unsigned long long)(all_reg_us ? (all_reg_us - first_node_us) / 1000 : 0),
                (unsigned long long)st.maps, (unsigned long long)st.ds_frames, (unsigned long long)st.us_bursts,
                (unsigned long long)st.im_bursts, (unsigned long long)st.im_collisions,
                (unsigned long long)st.req_bursts, (unsigned long long)st.req_collisions,
                (unsigned long long)st.late, (unsigned long long)st.bad_slot, (unsigned long long)st.decode_err,
                (unsigned long long)st.oversize, (unsigned long long)st.data_pdus,
                (unsigned long long)st.piggybacks, (unsigned long long)udp.send_errors,
                (unsigned long long)(pw ? pw->count() : 0));
    return 0;
}
