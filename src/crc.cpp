#include "docsis/crc.hpp"

#include <array>

namespace docsis {
namespace {
constexpr std::array<uint16_t, 256> make16() {
    std::array<uint16_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint16_t c = uint16_t(i);
        for (int k = 0; k < 8; ++k) c = (c & 1) ? uint16_t((c >> 1) ^ 0x8408) : uint16_t(c >> 1);
        t[i] = c;
    }
    return t;
}
constexpr std::array<uint32_t, 256> make32() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
        t[i] = c;
    }
    return t;
}
constexpr auto T16 = make16();
constexpr auto T32 = make32();
}  // namespace

uint16_t crc16_x25(const uint8_t* p, size_t n) {
    uint16_t c = 0xFFFF;
    for (size_t i = 0; i < n; ++i) c = uint16_t((c >> 8) ^ T16[(c ^ p[i]) & 0xFF]);
    return uint16_t(c ^ 0xFFFF);
}

uint32_t crc32_eth(const uint8_t* p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) c = (c >> 8) ^ T32[(c ^ p[i]) & 0xFF];
    return c ^ 0xFFFFFFFFu;
}
}  // namespace docsis
