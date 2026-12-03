// Virtual-time runner for sweeps: prints one JSON line per run.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "docsis/sim.hpp"

using namespace docsis;

static void usage() {
    std::fprintf(stderr,
                 "nd_sim [--cms N] [--seed S] [--rng-bo A,B] [--data-bo A,B] [--im-every K]\n"
                 "       [--policy drr|fcfs] [--quantum Q] [--spread-ms MS] [--until-s S]\n"
                 "       [--traffic-s S --heavy N --heavy-bytes a,b,..] [--light-bytes B]\n"
                 "       [--light-gap-ms MS] [--no-piggyback] [--pcap FILE]\n");
}

int main(int argc, char** argv) {
    SimConfig c;
    for (int i = 1; i < argc; ++i) {
        auto a = [&](const char* k) { return std::strcmp(argv[i], k) == 0 && i + 1 < argc; };
        if (a("--cms")) c.n_cms = std::strtoul(argv[++i], nullptr, 10);
        else if (a("--seed")) c.seed = std::strtoull(argv[++i], nullptr, 10);
        else if (a("--rng-bo")) std::sscanf(argv[++i], "%hhu,%hhu", &c.cmts.rng_bo_start, &c.cmts.rng_bo_end);
        else if (a("--data-bo")) std::sscanf(argv[++i], "%hhu,%hhu", &c.cmts.data_bo_start, &c.cmts.data_bo_end);
        else if (a("--im-every")) c.cmts.im_every = uint16_t(std::atoi(argv[++i]));
        else if (a("--policy")) c.cmts.policy = std::strcmp(argv[++i], "fcfs") == 0 ? Policy::FCFS : Policy::DRR;
        else if (a("--quantum")) c.cmts.drr_quantum = uint32_t(std::atoi(argv[++i]));
        else if (a("--spread-ms")) c.power_on_spread_us = std::strtoull(argv[++i], nullptr, 10) * 1000;
        else if (a("--until-s")) c.until_us = std::strtoull(argv[++i], nullptr, 10) * 1'000'000;
        else if (a("--traffic-s")) c.traffic_us = std::strtoull(argv[++i], nullptr, 10) * 1'000'000;
        else if (a("--heavy")) c.n_heavy = std::strtoul(argv[++i], nullptr, 10);
        else if (a("--heavy-bytes")) {
            c.heavy_bytes.clear();
            for (char* t = std::strtok(argv[++i], ","); t; t = std::strtok(nullptr, ","))
                c.heavy_bytes.push_back(uint16_t(std::atoi(t)));
        }
        else if (a("--light-bytes")) c.light_bytes = uint16_t(std::atoi(argv[++i]));
        else if (a("--light-gap-ms")) c.light_gap_us = uint32_t(std::atoi(argv[++i])) * 1000;
        else if (std::strcmp(argv[i], "--no-piggyback") == 0) c.piggyback = false;
        else if (a("--pcap")) c.pcap = argv[++i];
        else { usage(); return 2; }
    }
    SimResult r = run_sim(c);
    std::printf("%s\n", to_json(c, r).c_str());
    return r.registered == c.n_cms ? 0 : 1;
}
