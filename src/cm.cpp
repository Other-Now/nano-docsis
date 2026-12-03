#include "docsis/cm.hpp"

#include <algorithm>

#include "docsis/sample_config.hpp"

#ifndef ND_MAX_RNG_TRIES
#define ND_MAX_RNG_TRIES 16  // MULPI: re-initialise the MAC after 16 ranging retries
#endif

namespace docsis {

Cm::Cm(const CmConfig& c) : cfg_(c), rng_(c.seed) {}

void Cm::reset() {
    ++stats_.resets;
    st_ = WaitDesc;
    sid_ = 0;
    adj_timing_ = adj_power_ = 0;
    rng_w_ = 0;  // MAC re-init starts the backoff over at Ranging Backoff Start
    rng_pick_ = true;
    rng_waiting_ = false;
    rng_tries_ = reg_tries_ = 0;
    q_.clear();
    rs_ = Idle;
}

uint16_t Cm::slots_for(const Frame& f) const {
    size_t n = encode(f).size();
    if (std::holds_alternative<DataPdu>(f) && !std::get<DataPdu>(f).piggyback) n += 4;  // room for an EHDR
    return uint16_t((n + cfg_.bytes_per_slot - 1) / cfg_.bytes_per_slot);
}

void Cm::send(uint32_t slot, const Frame& f) {
    UsBurst b;
    b.shim.kind = SHIM_US;
    b.shim.slot = slot;
    int32_t noise = cfg_.timing_noise ? int32_t(rng_() % (2 * cfg_.timing_noise + 1)) - cfg_.timing_noise : 0;
    b.shim.timing_err = cfg_.timing0 + adj_timing_ + noise;
    b.shim.power_err = int8_t(std::clamp(cfg_.power0 + adj_power_, -127, 127));
    b.frame = encode(f);
    out_.push_back(std::move(b));
}

void Cm::enqueue(Frame f, uint64_t now_us) {
    if (q_.size() >= cfg_.qcap) { ++stats_.drops; return; }
    q_.push_back({std::move(f), now_us});
}

void Cm::start_contention(uint8_t w) {
    data_w_ = w;
    data_k_ = uint32_t(rng_() % (1u << data_w_));
    rs_ = Contending;
}

void Cm::on_ds(const Frame& f, uint64_t now_us) {
    const Mmm* m = std::get_if<Mmm>(&f);
    if (!m || !wants(m->da)) return;
    if (m->da == MAC_ALL_CM) cmts_mac_ = m->sa;  // learn the MAC Domain's address
    if (std::holds_alternative<Sync>(m->body)) have_sync_ = true;
    else if (std::holds_alternative<Ucd>(m->body)) have_ucd_ = true;
    else if (std::holds_alternative<Mdd>(m->body)) have_mdd_ = true;
    else if (auto* map = std::get_if<MapMsg>(&m->body)) on_map(*map, now_us);
    else if (auto* r = std::get_if<RngRsp>(&m->body)) { if (m->da == cfg_.mac) on_rng_rsp(*r, now_us); }
    else if (auto* rr = std::get_if<RegRspMp>(&m->body)) {
        if (m->da != cfg_.mac || st_ != WaitRegRsp || rr->sid != sid_) return;
        if (rr->response != 0) { reset(); return; }
        enqueue(Mmm{cmts_mac_, cfg_.mac, RegAck{sid_, 0, {}}}, now_us);
        st_ = Operational;  // REG-ACK is queued; registration completes when it is sent
    }
}

void Cm::on_rng_rsp(const RngRsp& r, uint64_t now_us) {
    // The CM must accept a RNG-RSP at any time; adjustments always apply.
    if (r.timing_adj) adj_timing_ += *r.timing_adj;
    if (r.power_adj) adj_power_ += *r.power_adj;
    if (r.status && *r.status == RNG_ABORT) { reset(); return; }
    if (st_ == InitRanging && rng_waiting_) {
        sid_ = r.sid;  // temporary SID
        st_ = StationRanging;
        rng_waiting_ = false;
        rng_tries_ = 0;
        return;
    }
    if (st_ == StationRanging && r.sid == sid_) {
        rng_waiting_ = false;
        if (r.status && *r.status == RNG_SUCCESS) {
            st_ = Ranged;
            stats_.t_ranged = now_us;
            // (A real CM now does DHCP, ToD and the TFTP config download.)
            enqueue(Mmm{cmts_mac_, cfg_.mac, RegReqMp{sid_, 1, 1, cm_reg_tlvs()}},
                    now_us);
        }
    }
}

void Cm::on_map(const MapMsg& m, uint64_t now_us) {
    rng_end_ = m.rng_bo_end;
    data_end_ = m.data_bo_end;
    size_t null_at = 0;
    while (null_at < m.ies.size() && m.ies[null_at].iuc != IUC_NULL) ++null_at;
    auto ie_len = [&](size_t i) { return uint16_t(m.ies[i + 1 < m.ies.size() ? i + 1 : i].offset - m.ies[i].offset); };

    if (st_ == InitRanging && !rng_waiting_) {
        if (rng_pick_) {
            rng_w_ = std::max(rng_w_, m.rng_bo_start);
            rng_k_ = uint32_t(rng_() % (1u << rng_w_));
            rng_pick_ = false;
        }
        for (size_t i = 0; i < null_at; ++i) {
            if (m.ies[i].iuc != IUC_INIT_MAINT || m.ies[i].sid != SID_BROADCAST) continue;
            if (rng_k_ > 0) { --rng_k_; continue; }
            send(m.alloc_start + m.ies[i].offset, Mmm{cmts_mac_, cfg_.mac,
                                                       RngReq{SID_INIT, 1}});
            ++stats_.init_rng_tx;
            rng_waiting_ = true;
            t3_ = now_us + cfg_.t3_us;
            break;
        }
        return;
    }
    if (st_ == StationRanging) {
        for (size_t i = 0; i < null_at; ++i) {
            if (m.ies[i].iuc != IUC_STATION_MAINT || m.ies[i].sid != sid_) continue;
            send(m.alloc_start + m.ies[i].offset, Mmm{cmts_mac_, cfg_.mac,
                                                       RngReq{sid_, 1}});
            rng_waiting_ = true;
            t3_ = now_us + cfg_.t3_us;
            break;
        }
        return;
    }
    if (st_ < Ranged) return;

    // --- request / grant engine
    bool granted = false, pending = false;
    for (size_t i = 0; i < m.ies.size(); ++i) {
        if (m.ies[i].sid != sid_ || (m.ies[i].iuc != IUC_SHORT && m.ies[i].iuc != IUC_LONG)) continue;
        if (i > null_at) { pending = true; continue; }  // zero-length grant after the Null IE
        if (q_.empty()) continue;
        if (st_ == Operational && std::holds_alternative<DataPdu>(q_.front().frame)) {
            if (rs_ == Outstanding) stats_.grant_lat_us.push_back(uint32_t(now_us - t_req_));
            stats_.access_us.push_back(uint32_t(now_us - q_.front().t_enq));
        }
        ++stats_.grants;
        granted = true;
        rs_ = Idle;
        transmit(m.alloc_start + m.ies[i].offset, ie_len(i), now_us);
    }
    if (rs_ == Outstanding && req_contention_ && !granted && !pending && m.ack_time >= req_slot_) {
        // The CMTS has processed our REQ's slot and neither granted nor
        // acknowledged it: assume a collision and back off harder.
        ++stats_.req_collisions;
        if (++req_tries_ > 16) {
            ++stats_.drops;
            q_.pop_front();
            req_tries_ = 0;
            rs_ = Idle;
        } else {
            start_contention(uint8_t(std::min<int>(data_w_ + 1, data_end_)));
        }
    }
    if (rs_ == Outstanding && pending) pig_deadline_ = now_us + cfg_.pig_timeout_us;
    if (rs_ == Idle && !q_.empty()) {
        req_tries_ = 0;
        start_contention(m.data_bo_start);
    }
    if (rs_ == Contending) {
        for (size_t i = 0; i < null_at; ++i) {
            if (m.ies[i].iuc != IUC_REQ) continue;
            uint32_t opps = ie_len(i) / cfg_.req_burst;
            if (data_k_ >= opps) { data_k_ -= opps; continue; }
            req_slot_ = m.alloc_start + m.ies[i].offset + data_k_ * cfg_.req_burst;
            send(req_slot_, ReqFrame{sid_, uint8_t(std::min<uint16_t>(255, slots_for(q_.front().frame)))});
            ++stats_.req_tx;
            rs_ = Outstanding;
            req_contention_ = true;
            t_req_ = now_us;
            break;
        }
    }
}

void Cm::transmit(uint32_t slot, uint16_t len, uint64_t now_us) {
    Tx tx = std::move(q_.front());
    q_.pop_front();
    if (auto* d = std::get_if<DataPdu>(&tx.frame); d && cfg_.piggyback && !q_.empty()) {
        // Ask for the next frame inside this one: no contention needed.
        d->piggyback = ReqFrame{sid_, uint8_t(std::min<uint16_t>(255, slots_for(q_.front().frame)))};
    }
    if (slots_for(tx.frame) > len) {
        q_.push_front(std::move(tx));  // grant too small; should not happen, re-request
        return;
    }
    send(slot, tx.frame);
    if (auto* d = std::get_if<DataPdu>(&tx.frame)) {
        ++stats_.data_frames;
        stats_.data_bytes += d->eth.size();
        if (d->piggyback) {
            ++stats_.pig_tx;
            rs_ = Outstanding;
            req_contention_ = false;
            t_req_ = now_us;
            pig_deadline_ = now_us + cfg_.pig_timeout_us;
        }
        return;
    }
    const Mmm& m = std::get<Mmm>(tx.frame);
    if (std::holds_alternative<RegReqMp>(m.body)) {
        st_ = WaitRegRsp;
        t6_ = now_us + cfg_.t6_us;
    } else if (std::holds_alternative<RegAck>(m.body)) {
        stats_.t_registered = now_us;
        next_light_ = now_us;
    }
}

void Cm::tick(uint64_t now_us) {
    if (stats_.t_start == 0) stats_.t_start = now_us ? now_us : 1;
    if (st_ == WaitDesc && have_sync_ && have_ucd_ && have_mdd_) {
        st_ = InitRanging;
        rng_pick_ = true;
    }
    if (rng_waiting_ && now_us > t3_) {
        rng_waiting_ = false;
        ++stats_.t3_timeouts;
        if (++rng_tries_ > ND_MAX_RNG_TRIES) { reset(); return; }
        if (st_ == InitRanging) {  // truncated binary exponential backoff
            rng_w_ = uint8_t(std::min<int>(rng_w_ + 1, rng_end_));
            rng_pick_ = true;
        }
    }
    if (st_ == WaitRegRsp && now_us > t6_) {
        if (++reg_tries_ > 3) { reset(); return; }
        st_ = Ranged;
        enqueue(Mmm{cmts_mac_, cfg_.mac, RegReqMp{sid_, 1, 1, cm_reg_tlvs()}}, now_us);
    }
    if (rs_ == Outstanding && !req_contention_ && now_us > pig_deadline_) rs_ = Idle;  // lost piggyback
    if (st_ == Operational && stats_.t_registered && traffic_on_) {
        if (next_light_ < stats_.t_registered) next_light_ = now_us;
        if (cfg_.traffic == Traffic::Heavy) {
            while (q_.size() < 4) enqueue(DataPdu{sample_eth(cfg_.mac, cfg_.pkt_bytes), std::nullopt}, now_us);
        } else if (cfg_.traffic == Traffic::Light && now_us >= next_light_) {
            enqueue(DataPdu{sample_eth(cfg_.mac, cfg_.pkt_bytes), std::nullopt}, now_us);
            std::exponential_distribution<double> gap(1.0 / cfg_.light_gap_us);
            next_light_ = now_us + uint64_t(gap(rng_)) + 1;
        }
    }
}

}  // namespace docsis
