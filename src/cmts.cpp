#include "docsis/cmts.hpp"

#include <algorithm>
#include <cstdlib>

#include "docsis/sample_config.hpp"

namespace docsis {

Cmts::Cmts(const CmtsConfig& c)
    : cfg_(c), sched_(c.policy, c.drr_quantum, uint32_t(c.map_len - c.req_min - c.im_len)) {}

void Cmts::emit(int node, const Mmm& m) {
    Bytes b = encode(m);
    if (tap_) tap_->push_back(b);
    out_.push_back({node, std::move(b)});
    ++st_.ds_frames;
}

uint16_t Cmts::alloc_sid() {
    for (int i = 0; i < 0x3FFE; ++i) {
        uint16_t s = next_sid_;
        next_sid_ = uint16_t(next_sid_ % 0x3FFD + 1);
        if (!cms_.count(s)) return s;
    }
    return 0;
}

void Cmts::tick(uint64_t now_us) {
    uint32_t cur = slot_at(now_us);
    if (!started_) {
        started_ = true;
        next_alloc_ = cur + cfg_.map_lead;
        next_sync_ = next_ucd_ = next_mdd_ = now_us;
    }
    if (now_us >= next_sync_) {
        emit(-1, Mmm{MAC_ALL_CM, cfg_.mac, Sync{uint32_t(now_us * 1024 / 100)}});  // 10.24 MHz ticks
        next_sync_ = now_us + cfg_.sync_us;
    }
    if (now_us >= next_ucd_) {
        emit(-1, Mmm{MAC_ALL_CM, cfg_.mac, default_ucd()});
        next_ucd_ = now_us + cfg_.ucd_us;
    }
    if (now_us >= next_mdd_) {
        emit(-1, Mmm{MAC_ALL_CM, cfg_.mac, default_mdd()});
        next_mdd_ = now_us + cfg_.mdd_us;
    }
    uint32_t late_slots = cfg_.late_us / cfg_.minislot_us;
    if (cur > late_slots) resolve_contention(cur - late_slots, now_us);
    while (cur + cfg_.map_lead >= next_alloc_) build_map(now_us);
}

void Cmts::resolve_contention(uint32_t upto, uint64_t now_us) {
    // An opportunity is resolved once every burst that could legally hit it
    // has had time to arrive; the MAP Ack Time then tells CMs how far we got.
    while (!contention_.empty() && contention_.begin()->first + cfg_.im_len <= upto) {
        auto node = contention_.extract(contention_.begin());
        auto& v = node.mapped();
        Frame f;
        if (v.size() == 1) {
            Pend& p = v[0];
            if (decode(p.frame, f) == Err::Ok) handle(p.node, p.shim, f, 0, 0, now_us);
            continue;
        }
        // Two or more modems in the same opportunity: the bursts are destroyed.
        bool is_req = decode(v[0].frame, f) == Err::Ok && std::holds_alternative<ReqFrame>(f);
        (is_req ? st_.req_collisions : st_.im_collisions) += v.size();
    }
    if (upto > cfg_.im_len) ack_time_ = std::max(ack_time_, upto - cfg_.im_len);
}

void Cmts::build_map(uint64_t now_us) {
    MapMsg m;
    m.alloc_start = next_alloc_;
    m.ack_time = ack_time_;
    m.rng_bo_start = cfg_.rng_bo_start; m.rng_bo_end = cfg_.rng_bo_end;
    m.data_bo_start = cfg_.data_bo_start; m.data_bo_end = cfg_.data_bo_end;
    uint16_t off = 0;
    if (map_index_ % cfg_.im_every == 0) {
        m.ies.push_back({SID_BROADCAST, IUC_INIT_MAINT, off});
        off = uint16_t(off + cfg_.im_len);
    }
    // Unicast ranging for modems that were told "continue".
    uint16_t sm = 0;
    for (auto& [sid, cm] : cms_) {
        if (sm >= cfg_.sm_per_map || off + cfg_.sm_len + cfg_.req_min > cfg_.map_len) break;
        if (cm.sm_due_us == 0 || cm.sm_due_us > now_us) continue;
        m.ies.push_back({sid, IUC_STATION_MAINT, off});
        off = uint16_t(off + cfg_.sm_len);
        cm.sm_due_us = now_us + cfg_.sm_retry_us;
        ++sm;
    }
    // Data grants from the scheduler; the rest of the MAP becomes request slots.
    uint32_t cap = cfg_.map_len - off - cfg_.req_min;
    for (const Grant& g : sched_.schedule(cap)) {
        m.ies.push_back({g.sid, g.len <= 6 ? uint8_t(IUC_SHORT) : uint8_t(IUC_LONG), off});
        off = uint16_t(off + g.len);
        ++st_.grants;
        st_.granted_slots += g.len;
        auto it = cms_.find(g.sid);
        if (it != cms_.end()) it->second.granted_slots += g.len;
    }
    m.ies.push_back({SID_BROADCAST, IUC_REQ, off});
    m.ies.push_back({0, IUC_NULL, cfg_.map_len});
    for (uint16_t sid : sched_.pending()) {  // zero-length grants = "grant pending"
        if (m.ies.size() >= cfg_.max_map_ies) { ++st_.ie_overflow; break; }
        m.ies.push_back({sid, IUC_LONG, cfg_.map_len});
        ++st_.pending_ies;
    }
    issued_.push_back({m.alloc_start, m.ies});
    while (issued_.size() > 64) issued_.pop_front();
    emit(-1, Mmm{MAC_ALL_CM, cfg_.mac, std::move(m)});
    st_.refused = sched_.refused();
    next_alloc_ += cfg_.map_len;
    ++map_index_;
    ++st_.maps;
}

bool Cmts::lookup(uint32_t slot, MapIe& ie, uint32_t& ie_start, uint32_t& ie_len) const {
    for (auto it = issued_.rbegin(); it != issued_.rend(); ++it) {
        if (slot < it->start || slot >= it->start + cfg_.map_len) continue;
        uint32_t rel = slot - it->start;
        const auto& ies = it->ies;
        for (size_t i = 0; i + 1 < ies.size() && ies[i].iuc != IUC_NULL; ++i) {
            uint32_t end = ies[i + 1].offset;
            if (rel >= ies[i].offset && rel < end) {
                ie = ies[i];
                ie_start = it->start + ies[i].offset;
                ie_len = end - ies[i].offset;
                return true;
            }
        }
        return false;
    }
    return false;
}

void Cmts::on_burst(int node, const Shim& s, const uint8_t* p, size_t n, uint64_t now_us) {
    ++st_.us_bursts;
    if (tap_) tap_->emplace_back(p, p + n);
    Frame f;
    if (decode(p, n, f) != Err::Ok) { ++st_.decode_err; return; }
    MapIe ie;
    uint32_t start = 0, len = 0;
    if (!lookup(s.slot, ie, start, len)) { ++st_.bad_slot; return; }
    uint32_t cur = slot_at(now_us);
    if (cur > start + len + cfg_.late_us / cfg_.minislot_us) { ++st_.late; return; }
    if (n > size_t(len) * cfg_.bytes_per_slot) { ++st_.oversize; return; }  // burst overruns its interval

    if (ie.iuc == IUC_INIT_MAINT || ie.iuc == IUC_REQ) {
        bool aligned = ie.iuc == IUC_INIT_MAINT
                           ? s.slot == start
                           : (s.slot - start) % cfg_.req_burst == 0 && s.slot + cfg_.req_burst <= start + len;
        bool right_kind = ie.iuc == IUC_REQ ? std::holds_alternative<ReqFrame>(f)
                                            : std::holds_alternative<Mmm>(f) &&
                                                  std::holds_alternative<RngReq>(std::get<Mmm>(f).body) &&
                                                  std::get<RngReq>(std::get<Mmm>(f).body).sid == SID_INIT;
        if (!aligned || !right_kind) { ++st_.bad_slot; return; }
        (ie.iuc == IUC_REQ ? st_.req_bursts : st_.im_bursts)++;
        contention_[s.slot].push_back({node, s, Bytes(p, p + n)});
        return;
    }
    handle(node, s, f, ie.sid, ie.iuc, now_us);
}

void Cmts::handle(int node, const Shim& s, const Frame& f, uint16_t slot_sid, uint8_t iuc, uint64_t now_us) {
    if (auto* r = std::get_if<ReqFrame>(&f)) {
        auto it = cms_.find(r->sid);
        if (it != cms_.end() && it->second.state != CmRec::Ranging) sched_.request(r->sid, r->minislots, now_us);
        return;
    }
    if (auto* d = std::get_if<DataPdu>(&f)) {
        auto it = cms_.find(slot_sid);
        if (it == cms_.end() || (iuc != IUC_SHORT && iuc != IUC_LONG)) { ++st_.bad_slot; return; }
        ++st_.data_pdus;
        st_.data_bytes += d->eth.size();
        it->second.rx_bytes += d->eth.size();
        if (d->piggyback && d->piggyback->sid == slot_sid) {
            ++st_.piggybacks;
            sched_.request(slot_sid, d->piggyback->minislots, now_us);
        }
        return;
    }
    const Mmm& m = std::get<Mmm>(f);
    if (auto* rq = std::get_if<RngReq>(&m.body)) {
        if (rq->sid != SID_INIT && (iuc != IUC_STATION_MAINT || rq->sid != slot_sid)) { ++st_.bad_slot; return; }
        range(node, s, m, rq->sid, now_us);
        return;
    }
    auto it = cms_.find(slot_sid);
    if (it == cms_.end()) { ++st_.bad_slot; return; }
    CmRec& cm = it->second;
    if (auto* rr = std::get_if<RegReqMp>(&m.body)) {
        if (rr->sid != slot_sid || cm.state == CmRec::Ranging) { ++st_.bad_slot; return; }
        ++st_.reg_req;
        Bytes caps;  // echo the modem-capabilities TLV back, as a CMTS confirms what it accepts
        Writer w(caps);
        w.tlv8(3, 1);
        cm.state = cm.state == CmRec::Registered ? CmRec::Registered : CmRec::RegRspSent;
        emit(cm.node, Mmm{cm.mac, cfg_.mac, RegRspMp{cm.sid, 0, 1, 1, caps}});
        return;
    }
    if (auto* ra = std::get_if<RegAck>(&m.body)) {
        if (ra->sid != slot_sid) { ++st_.bad_slot; return; }
        ++st_.reg_ack;
        if (cm.state != CmRec::Registered) { cm.state = CmRec::Registered; ++n_registered_; }
        return;
    }
    ++st_.bad_slot;  // a downstream-only message type arriving upstream
}

void Cmts::range(int node, const Shim& s, const Mmm& m, uint16_t sid, uint64_t now_us) {
    ++st_.rng_req;
    bool initial = sid == SID_INIT;
    if (initial) {
        auto bm = by_mac_.find(m.sa);
        if (bm != by_mac_.end()) {  // the modem re-initialised: start it over
            sid = bm->second;
            CmRec& old = cms_[sid];
            if (old.state == CmRec::Registered) --n_registered_;
            sched_.drop(sid);
            old = CmRec{};
        } else {
            sid = alloc_sid();
            if (sid == 0) return;
            by_mac_[m.sa] = sid;
        }
        CmRec& cm = cms_[sid];
        cm.mac = m.sa;
        cm.sid = sid;
    }
    CmRec& cm = cms_[sid];
    cm.node = node;
    bool good = std::abs(s.timing_err) < cfg_.timing_ok && std::abs(s.power_err) < cfg_.power_ok;
    RngRsp rsp;
    rsp.sid = sid;
    rsp.us_ch = 1;
    rsp.timing_adj = -s.timing_err;
    rsp.power_adj = int8_t(-s.power_err);
    // Initial ranging always answers "continue" and follows up with a unicast
    // station-maintenance opportunity; that is where "success" is given.
    if (!initial && good) {
        rsp.status = RNG_SUCCESS;
        if (cm.state == CmRec::Ranging) cm.state = CmRec::Ranged;
        cm.sm_due_us = 0;
    } else if (++cm.sm_tries > 16) {
        rsp.status = RNG_ABORT;
        cm.sm_due_us = 0;
    } else {
        rsp.status = RNG_CONTINUE;
        cm.sm_due_us = now_us;
    }
    ++st_.rng_rsp;
    emit(node, Mmm{cm.mac, cfg_.mac, rsp});
}

}  // namespace docsis
