#include "net.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>

namespace net {

uint64_t now_us() {
    return uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool resolve(const std::string& host, uint16_t port, Addr& out) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return false;
    std::memcpy(&out.sa, res->ai_addr, sizeof(sockaddr_in));
    out.sa.sin_port = htons(port);
    freeaddrinfo(res);
    return true;
}

bool Udp::bind(uint16_t port) {
    fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd_ < 0) return false;
    int sz = 8 << 20;  // a 1000-modem node gets bursts of MAP fan-out; keep drops at zero
    setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    return ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0;
}

void Udp::send(const Addr& to, const docsis::Bytes& b) {
    if (sendto(fd_, b.data(), b.size(), 0, reinterpret_cast<const sockaddr*>(&to.sa), sizeof to.sa) < 0)
        ++send_errors;
}

long Udp::try_recv(uint8_t* buf, size_t cap, Addr& from) {
    socklen_t l = sizeof from.sa;
    ssize_t n = recvfrom(fd_, buf, cap, 0, reinterpret_cast<sockaddr*>(&from.sa), &l);
    return n < 0 ? -1 : long(n);
}

long Udp::recv(uint8_t* buf, size_t cap, Addr& from, int timeout_us) {
    long n = try_recv(buf, cap, from);
    if (n >= 0) return n;
    timespec ts{0, long(timeout_us) * 1000};
    pollfd p{fd_, POLLIN, 0};
    if (ppoll(&p, 1, &ts, nullptr) <= 0) return -1;
    return try_recv(buf, cap, from);
}

}  // namespace net
