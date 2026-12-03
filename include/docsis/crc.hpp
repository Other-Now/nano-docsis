#pragma once
#include <cstddef>
#include <cstdint>

namespace docsis {
// HCS: CRC-CCITT (x^16+x^12+x^5+1) as defined in ITU-T X.25
// (reflected, init 0xFFFF, final xor 0xFFFF). MULPI 6.2.1.3.
uint16_t crc16_x25(const uint8_t* p, size_t n);
// IEEE 802.3 CRC-32, used for the Ethernet / MMM trailer.
uint32_t crc32_eth(const uint8_t* p, size_t n);
}  // namespace docsis
