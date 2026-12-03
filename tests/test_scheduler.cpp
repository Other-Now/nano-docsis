#include "check.hpp"
#include "docsis/scheduler.hpp"

using namespace docsis;

TEST(fcfs_grants_in_arrival_order_and_blocks_on_head) {
    Scheduler s(Policy::FCFS, 0);
    s.request(1, 10, 0);
    s.request(2, 50, 1);
    s.request(3, 5, 2);
    auto g = s.schedule(40);
    CHECK(g.size() == 1 && g[0].sid == 1);  // SID 2 does not fit; SID 3 must wait behind it
    CHECK(s.pending() == (std::vector<uint16_t>{2, 3}));
    g = s.schedule(60);
    CHECK(g.size() == 2 && g[0].sid == 2 && g[1].sid == 3);
}

TEST(drr_lets_small_requests_overtake_a_big_one) {
    // FCFS serves the 20-slot request first because it arrived first. DRR with
    // a 4-slot quantum needs 5 visits before the big request is covered, so
    // the small one is granted ahead of it. (With one outstanding request per
    // SID and only two SIDs, long-run byte shares end up the same either way;
    // the fairness gain needs many SIDs -- see the nd_sim sweep.)
    for (Policy p : {Policy::FCFS, Policy::DRR}) {
        Scheduler s(p, 4);
        s.request(1, 20, 0);
        s.request(2, 4, 1);
        auto g = s.schedule(24);
        CHECK(g.size() == 2);
        CHECK(g[0].sid == (p == Policy::FCFS ? 1 : 2));
    }
}

TEST(request_that_can_never_fit_is_refused) {
    Scheduler s(Policy::FCFS, 0, 56);
    s.request(1, 96, 0);  // a 1500 B frame at 16 B/minislot: larger than any MAP's data area
    s.request(2, 4, 0);
    auto g = s.schedule(56);
    CHECK(s.refused() == 1);
    CHECK(g.size() == 1 && g[0].sid == 2);  // no head-of-line deadlock
}

TEST(rerequest_updates_amount_keeps_place) {
    Scheduler s(Policy::FCFS, 0);
    s.request(1, 10, 0);
    s.request(2, 10, 0);
    s.request(1, 30, 0);
    auto g = s.schedule(100);
    CHECK(g.size() == 2 && g[0].sid == 1 && g[0].len == 30);
}

TEST(drop_forgets_sid) {
    Scheduler s(Policy::DRR, 8);
    s.request(1, 10, 0);
    s.drop(1);
    CHECK(s.schedule(100).empty() && s.pending().empty());
}
