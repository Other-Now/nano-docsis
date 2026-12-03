// Minimal pcap writer, LINKTYPE_DOCSIS (143): each record is one DOCSIS MAC
// frame starting at FC, which is what Wireshark's "docsis" dissector expects.
#pragma once
#include <chrono>
#include <cstdio>

#include "docsis/bytes.hpp"

namespace docsis {

class PcapWriter {
public:
    explicit PcapWriter(const char* path) {
        f_ = std::fopen(path, "wb");
        if (!f_) return;
        uint32_t h[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, 143};
        // magic, ver 2.4 (as two u16 LE), thiszone, sigfigs, snaplen, linktype
        uint16_t ver[2] = {2, 4};
        std::fwrite(&h[0], 4, 1, f_);
        std::fwrite(ver, 2, 2, f_);
        std::fwrite(&h[2], 4, 4, f_);
    }
    ~PcapWriter() { if (f_) std::fclose(f_); }
    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;
    bool ok() const { return f_ != nullptr; }
    void write(const Bytes& frame) {
        if (!f_) return;
        auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count();
        uint32_t rec[4] = {uint32_t(us / 1000000), uint32_t(us % 1000000), uint32_t(frame.size()),
                           uint32_t(frame.size())};
        std::fwrite(rec, 4, 4, f_);
        std::fwrite(frame.data(), 1, frame.size(), f_);
        ++count_;
    }
    void flush() { if (f_) std::fflush(f_); }
    uint64_t count() const { return count_; }
private:
    std::FILE* f_ = nullptr;
    uint64_t count_ = 0;
};

}  // namespace docsis
