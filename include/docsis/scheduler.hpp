// Upstream bandwidth scheduler: turns outstanding requests into data grants
// for one MAP. Two policies so they can be compared:
//   FCFS - grant requests strictly in arrival order (head-of-line blocks).
//   DRR  - deficit round robin (Shreedhar & Varghese) over SIDs, quantum in minislots.
#pragma once
#include <cstdint>
#include <deque>
#include <unordered_map>
#include <vector>

namespace docsis {

enum class Policy { FCFS, DRR };

struct Grant {
    uint16_t sid;
    uint16_t len;        // minislots
    uint64_t t_req_us;   // when the request reached the CMTS
};

class Scheduler {
public:
    // max_len: the largest grant one MAP can ever hold. A request above it
    // could never be served and, under strict FIFO, would block every other
    // modem forever -- so it is refused at the door (and counted).
    Scheduler(Policy p, uint32_t quantum, uint32_t max_len = 0xFFFF)
        : policy_(p), quantum_(quantum), max_len_(max_len) {}

    // A REQ (contention or piggyback) for `minislots`. A CM has at most one
    // outstanding request per SID; a newer one replaces the old amount.
    void request(uint16_t sid, uint16_t minislots, uint64_t now_us);
    // Forget a SID (CM reset / deregistered).
    void drop(uint16_t sid);

    // Fill up to `capacity` minislots with grants; each request is granted
    // whole (no fragmentation) or not at all in this MAP.
    std::vector<Grant> schedule(uint32_t capacity);

    // SIDs that still have a request waiting after schedule() -- these get a
    // zero-length "grant pending" IE so the CM does not re-request.
    std::vector<uint16_t> pending() const;
    size_t backlog() const { return reqs_.size(); }
    uint64_t refused() const { return refused_; }

private:
    struct Req {
        uint16_t len;
        uint64_t t_us;
        uint64_t seq;
        int64_t deficit = 0;
        bool topped = false;  // quantum already added for the current DRR turn
    };
    Policy policy_;
    uint32_t quantum_;
    uint32_t max_len_;
    uint64_t seq_ = 0, refused_ = 0;
    std::unordered_map<uint16_t, Req> reqs_;
    std::deque<uint16_t> order_;  // FCFS: arrival order; DRR: active list
};

}  // namespace docsis
