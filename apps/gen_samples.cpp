// Writes one of every supported frame to a pcap so the Wireshark DOCSIS
// dissector can be checked against the codec in isolation.
#include <cstdio>

#include "docsis/mmm.hpp"
#include "docsis/pcap.hpp"
#include "docsis/sample_config.hpp"

using namespace docsis;

int main(int argc, char** argv) {
    const char* path = argc > 1 ? argv[1] : "samples.pcap";
    PcapWriter pw(path);
    if (!pw.ok()) { std::perror(path); return 1; }
    Mac cmts{0x00, 0x10, 0x95, 0x00, 0x00, 0x01};
    Mac cm{0x00, 0x11, 0x22, 0x00, 0x00, 0x07};

    std::vector<Frame> fs;
    fs.push_back(Mmm{MAC_ALL_CM, cmts, Sync{123456}});
    fs.push_back(Mmm{MAC_ALL_CM, cmts, default_ucd()});
    MapMsg map;
    map.alloc_start = 1000; map.ack_time = 900;
    map.ies = {{SID_BROADCAST, IUC_INIT_MAINT, 0}, {SID_BROADCAST, IUC_REQ, 12}, {0x101, IUC_LONG, 28},
               {0, IUC_NULL, 80}, {0x102, IUC_LONG, 80}};
    fs.push_back(Mmm{MAC_ALL_CM, cmts, map});
    fs.push_back(Mmm{MAC_ALL_CM, cmts, default_mdd()});
    fs.push_back(Mmm{cmts, cm, RngReq{0, 1}});
    RngRsp rr; rr.sid = 0x101; rr.timing_adj = -1234; rr.power_adj = 8; rr.status = RNG_CONTINUE;
    fs.push_back(Mmm{cm, cmts, rr});
    fs.push_back(Mmm{cmts, cm, RegReqMp{0x101, 1, 1, cm_reg_tlvs()}});
    fs.push_back(Mmm{cm, cmts, RegRspMp{0x101, 0, 1, 1, cm_reg_tlvs()}});
    fs.push_back(Mmm{cmts, cm, RegAck{0x101, 0, {}}});
    fs.push_back(ReqFrame{0x101, 17});
    fs.push_back(DataPdu{sample_eth(cm, 200), std::nullopt});
    fs.push_back(DataPdu{sample_eth(cm, 512), ReqFrame{0x101, 33}});
    for (auto& f : fs) pw.write(encode(f));
    std::printf("wrote %zu frames to %s\n", fs.size(), path);
}
