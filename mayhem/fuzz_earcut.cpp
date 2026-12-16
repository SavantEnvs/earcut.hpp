// libFuzzer harness for mapbox::earcut (include/mapbox/earcut.hpp).
//
// The header's public entry points are mapbox::earcut<N>(polygon) and the opt-in Delaunay
// post-pass mapbox::refine<N>(triangles, coords). A polygon is a list of rings (ring 0 = outer
// contour, the rest = holes), each a list of 2-D points. In the wild the geometry is untrusted
// (e.g. decoded vector tiles), so the harness decodes the fuzz input into such a polygon,
// triangulates it, and (mode bit 1) refines the triangulation the way a caller would: refine
// over earcut's output with the polygon's points flattened in vertex-index order.
//
// Input layout:
//   byte 0      mode
//                 bit 0 = 0: points are int16 LE pairs (x, y)        -> 4 bytes/point
//                 bit 0 = 1: points are int32 LE pairs / 256.0 each  -> 8 bytes/point
//                            (fractional coordinates; always finite)
//                 bit 1 = 1: also run mapbox::refine(indices, flatPoints) on earcut's output
//   then repeated rings: [u16 LE point count][count points]
//   A ring whose points run past the end of the input is truncated to the points present.
//
// Oracles (beyond ASan/UBSan): the result is a list of triangles (size % 3 == 0) whose
// indices all address the flattened vertex list, and triangulating the same polygon twice
// yields the same indices (earcut is deterministic). The second call only runs for polygons
// below kDeterminismMaxPoints, so large inputs (thousands of points under ASan) are not paid
// for twice. After refine, the index count is unchanged and every index is still in range
// (refine only flips edges in place).
//
// State: the harness keeps none. refine() reuses a library-internal `static thread_local`
// detail::Refiner whose scratch buffers persist across calls by design; each call bumps a
// generation counter and re-initialises the slots it reads, so a result does not depend on
// earlier inputs.
#include <mapbox/earcut.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

using Point = std::array<double, 2>;
using Ring = std::vector<Point>;
using Polygon = std::vector<Ring>;

struct Reader {
    const uint8_t* p;
    size_t n;
    bool take(void* out, size_t k) {
        if (n < k) return false;
        std::memcpy(out, p, k);
        p += k;
        n -= k;
        return true;
    }
};

uint16_t le16(const uint8_t* b) { return uint16_t(b[0] | (b[1] << 8)); }
uint32_t le32(const uint8_t* b) {
    return uint32_t(b[0]) | (uint32_t(b[1]) << 8) | (uint32_t(b[2]) << 16) | (uint32_t(b[3]) << 24);
}

bool readPoint(Reader& r, bool wide, Point& out) {
    if (wide) {
        uint8_t b[8];
        if (!r.take(b, sizeof b)) return false;
        out[0] = double(int32_t(le32(b))) / 256.0;
        out[1] = double(int32_t(le32(b + 4))) / 256.0;
    } else {
        uint8_t b[4];
        if (!r.take(b, sizeof b)) return false;
        out[0] = double(int16_t(le16(b)));
        out[1] = double(int16_t(le16(b + 2)));
    }
    return true;
}

constexpr size_t kDeterminismMaxPoints = 2000;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return 0;
    Reader r{data + 1, size - 1};
    const bool wide = data[0] & 1;
    const bool doRefine = data[0] & 2;

    Polygon poly;
    size_t total = 0;
    uint8_t cnt[2];
    while (r.take(cnt, sizeof cnt)) {
        const uint16_t count = le16(cnt);
        Ring ring;
        ring.reserve(count);
        Point pt;
        for (uint16_t i = 0; i < count && readPoint(r, wide, pt); i++) ring.push_back(pt);
        total += ring.size();
        poly.push_back(std::move(ring));
    }

    std::vector<uint32_t> indices = mapbox::earcut<uint32_t>(poly);
    if (indices.size() % 3 != 0) __builtin_trap();
    for (uint32_t idx : indices) {
        if (idx >= total) __builtin_trap();
    }

    if (total < kDeterminismMaxPoints) {
        const std::vector<uint32_t> again = mapbox::earcut<uint32_t>(poly);
        if (again != indices) __builtin_trap();
    }

    if (doRefine) {
        std::vector<Point> flat;
        flat.reserve(total);
        for (const Ring& ring : poly) flat.insert(flat.end(), ring.begin(), ring.end());
        const size_t before = indices.size();
        mapbox::refine(indices, flat);
        if (indices.size() != before) __builtin_trap();
        for (uint32_t idx : indices) {
            if (idx >= total) __builtin_trap();
        }
    }
    return 0;
}
