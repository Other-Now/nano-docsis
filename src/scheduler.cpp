#include "docsis/scheduler.hpp"

#include <algorithm>

namespace docsis {

void Scheduler::request(uint16_t sid, uint16_t minislots, uint64_t now_us) {
    if (minislots == 0) return;
    if (minislots > max_len_) { ++refused_; return; }
    auto it = reqs_.find(sid);
    if (it != reqs_.end()) {  // update amount, keep position in the queue
        it->second.len = minislots;
        return;
    }
    reqs_[sid] = Req{minislots, now_us, seq_++};
    order_.push_back(sid);
}

void Scheduler::drop(uint16_t sid) {
    if (reqs_.erase(sid)) order_.erase(std::remove(order_.begin(), order_.end(), sid), order_.end());
}

std::vector<Grant> Scheduler::schedule(uint32_t capacity) {
    std::vector<Grant> out;
    if (policy_ == Policy::FCFS) {
        while (!order_.empty()) {
            auto& r = reqs_[order_.front()];
            if (r.len > capacity) break;  // strict FIFO: the head blocks everyone behind it
            capacity -= r.len;
            out.push_back({order_.front(), r.len, r.t_us});
            reqs_.erase(order_.front());
            order_.pop_front();
        }
        return out;
    }
    // DRR. Every active SID gets `quantum` added once per turn; a request is
    // served when its deficit covers it. An idle SID's deficit resets to 0.
    // Terminates: each pass over an unservable head adds quantum, so some head
    // eventually becomes servable and is either granted or ends the MAP.
    while (!order_.empty() && capacity > 0) {
        uint16_t sid = order_.front();
        auto& r = reqs_[sid];
        if (!r.topped) { r.deficit += quantum_; r.topped = true; }
        if (r.len <= r.deficit) {
            if (r.len > capacity) break;  // keep the turn; finish it in the next MAP
            capacity -= r.len;
            out.push_back({sid, r.len, r.t_us});
            reqs_.erase(sid);
            order_.pop_front();
        } else {
            r.topped = false;  // carry the deficit to the next round
            order_.pop_front();
            order_.push_back(sid);
        }
    }
    return out;
}

std::vector<uint16_t> Scheduler::pending() const { return {order_.begin(), order_.end()}; }

}  // namespace docsis
