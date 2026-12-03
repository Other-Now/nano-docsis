// libFuzzer target for the frame decoder.
// Properties checked on every input:
//   1. decode() never crashes / reads out of bounds (ASan + UBSan).
//   2. If decode() accepts the bytes, encode() of the result decodes again to
//      an equal value (semantic round trip), and re-encoding is a fixed point.
// Built with -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION so HCS/CRC checks are
// skipped (see mmm.cpp); encode() always writes correct checksums.
#include <cstdlib>

#include "docsis/mmm.hpp"

using namespace docsis;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Frame f;
    if (decode(data, size, f) != Err::Ok) return 0;
    Bytes b = encode(f);
    Frame g;
    if (decode(b, g) != Err::Ok) std::abort();
    if (!(g == f)) std::abort();
    if (encode(g) != b) std::abort();
    return 0;
}
