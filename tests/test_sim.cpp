#include "check.hpp"
#include "docsis/sim.hpp"

using namespace docsis;

TEST(fifty_modems_register_cleanly) {
    SimConfig c;
    c.n_cms = 50;
    c.until_us = 30'000'000;
    SimResult r = run_sim(c);
    CHECK(r.registered == 50);
    CHECK(r.cmts.decode_err == 0 && r.cmts.bad_slot == 0 && r.cmts.late == 0 && r.cmts.oversize == 0);
    CHECK(r.cmts.reg_ack == 50);
}

TEST(simulation_is_deterministic) {
    SimConfig c;
    c.n_cms = 40;
    c.until_us = 30'000'000;
    CHECK(to_json(c, run_sim(c)) == to_json(c, run_sim(c)));
}

TEST(tiny_backoff_window_causes_ranging_collisions) {
    SimConfig c;
    c.n_cms = 200;
    c.until_us = 60'000'000;
    c.cmts.rng_bo_start = 0;
    c.cmts.rng_bo_end = 0;  // every modem picks the first opportunity
    SimResult tiny = run_sim(c);
    c.cmts.rng_bo_start = 5;
    c.cmts.rng_bo_end = 9;
    SimResult wide = run_sim(c);
    CHECK(tiny.cmts.im_collisions > wide.cmts.im_collisions);
    CHECK(wide.registered == 200);
}

TEST(traffic_phase_produces_grants_and_piggybacks) {
    SimConfig c;
    c.n_cms = 20;
    c.n_heavy = 4;
    c.heavy_bytes = {1500, 256};
    c.traffic_us = 3'000'000;
    c.until_us = 60'000'000;
    SimResult r = run_sim(c);
    CHECK(r.registered == 20);
    CHECK(r.cmts.piggybacks > 100);
    CHECK(r.heavy_bytes_rx.size() == 4);
    CHECK(r.jain_heavy > 0.5);
    CHECK(r.cmts.refused == 0 && r.cmts.oversize == 0);
}

TEST(fcfs_equals_drr_with_quantum_above_largest_request) {
    // A quantum >= every request makes DRR serve each head on its first
    // visit, which is exactly FCFS: a cheap cross-check of both code paths.
    SimConfig c;
    c.n_cms = 20;
    c.n_heavy = 4;
    c.heavy_bytes = {1500, 256};
    c.traffic_us = 2'000'000;
    c.until_us = 60'000'000;
    c.cmts.policy = Policy::FCFS;
    SimResult a = run_sim(c);
    c.cmts.policy = Policy::DRR;
    c.cmts.drr_quantum = 255;
    SimResult b = run_sim(c);
    CHECK(a.heavy_bytes_rx == b.heavy_bytes_rx);
}
