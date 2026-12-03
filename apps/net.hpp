// Tiny UDP + clock helpers shared by the cmts and cm_sim binaries (Linux).
#pragma once
#include <netinet/in.h>

#include <cstdint>
#include <string>

#include "docsis/bytes.hpp"

namespace net {

uint64_t now_us();  // monotonic

struct Addr {
    sockaddr_in sa{};
    bool operator==(const Addr& o) const {
        return sa.sin_addr.s_addr == o.sa.sin_addr.s_addr && sa.sin_port == o.sa.sin_port;
    }
};

bool resolve(const std::string& host, uint16_t port, Addr& out);

class Udp {
public:
    bool bind(uint16_t port);  // port 0 = ephemeral
    void send(const Addr& to, const docsis::Bytes& b);
    // Waits up to timeout_us for one datagram; returns its size or -1.
    long recv(uint8_t* buf, size_t cap, Addr& from, int timeout_us);
    // Non-blocking receive; returns size or -1 when nothing is queued.
    long try_recv(uint8_t* buf, size_t cap, Addr& from);
    uint64_t send_errors = 0;
private:
    int fd_ = -1;
};

}  // namespace net
