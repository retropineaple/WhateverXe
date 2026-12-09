// -wex-flip-trace: lock-free flip timing counters for pipe A (diagnostic, off by default).
// Submit side runs in thread context (IGAccelDisplayPipe::performTransaction); the IRQ side runs in the display
// interrupt filter, so it only does relaxed atomic adds and plain loads. Nothing here allocates, sleeps or logs.
// Published as plain counters (no pointers). Compare two snapshots to measure one test.
#ifndef KERN_FLIP_TRACE_HPP
#define KERN_FLIP_TRACE_HPP
#include <stdint.h>

namespace FlipTrace {

// Pipe A registers (Linux intel_display_regs: PIPE_FRMCOUNT_G4X, PLANE_SURF(A,1), PLANE_SURFLIVE(A,1)).
constexpr uint32_t FrameCount = 0x70040, PlaneSurface = 0x7019C, PlaneSurfaceLive = 0x701AC;
// GT0_PERF_LIMIT_REASONS (Linux intel_gt_regs.h), in the always-on GT power range.
constexpr uint32_t GTPerfLimitReasons = 0x1381A8;
// GEN12 RPSTAT1 mirror (as read by the existing N97GTPowerSample): bits 19:11 x 50/3 MHz, 0 while in RC6.
constexpr uint32_t GTStatus = 0x1381B4;
constexpr unsigned LimitBits = 12;        // GT0_PERF_LIMIT_REASONS bits 0..11 (PROCHOT 0, thermal 1, RATL 5,
                                          // VR thermal 6, VR TDC 7, PL4 8, PL1 10, PL2 11)
inline uint32_t gtMHz(uint32_t rpstat) { return ((rpstat >> 11) & 0x1FF) * 50 / 3; }

constexpr unsigned DurationBuckets = 8;   // <0.1, <0.5, <1, <2, <4, <8, <16, >=16 ms
constexpr unsigned FrameBuckets = 6;      // flip-done after 0, 1, 2, 3, 4, >=5 refreshes

inline unsigned durationBucket(uint64_t ns) {
	static const uint64_t limits[DurationBuckets - 1] {100000, 500000, 1000000, 2000000, 4000000, 8000000, 16000000};
	for (unsigned i = 0; i < DurationBuckets - 1; ++i) if (ns < limits[i]) return i;
	return DurationBuckets - 1;
}
inline unsigned frameBucket(uint32_t frames) { return frames >= FrameBuckets - 1 ? FrameBuckets - 1 : frames; }

// Frames elapsed between two 32-bit frame-counter reads (wraps).
inline uint32_t framesBetween(uint32_t from, uint32_t to) { return to - from; }

// The armed surface address differs from the live one: a flip is waiting for a later refresh.
// Bits 11:0 of PLANE_SURF are control/reserved; compare the 4 KiB-aligned address only.
inline bool flipPending(uint32_t armed, uint32_t live) { return (armed & ~0xFFFU) != (live & ~0xFFFU); }

struct Counters {
	uint64_t schema {2};
	uint64_t submits {};                       // performTransaction calls
	uint64_t submitDuration[DurationBuckets] {};
	uint64_t submitMaxNs {};
	uint64_t vblanks {};                       // pipe A vblank interrupts seen
	uint64_t pendingAtVblank {};               // vblanks with a flip armed but not yet live
	uint64_t flipDones {};                     // pipe A flip-done interrupts
	uint64_t flipFrames[FrameBuckets] {};      // refreshes from the latest submit to flip-done
	uint64_t flipLatency[DurationBuckets] {};  // time from the latest submit to flip-done
	uint64_t unpaired {};                      // flip-done with no submit seen since the previous one
	uint64_t gtSamples {};                     // one per vblank
	uint64_t gtAwake {};                       // samples with the GT out of RC6
	uint64_t gtMHzSum {};                      // sum of awake frequencies (average = gtMHzSum / gtAwake)
	uint64_t gtMHzMax {};
	uint64_t gtLimit[LimitBits] {};            // samples with each limit-reason bit set
};

template<class T> inline void add(T &v, T x = 1) { __atomic_fetch_add(&v, x, __ATOMIC_RELAXED); }
inline void raiseMax(uint64_t &v, uint64_t x) {
	uint64_t cur = __atomic_load_n(&v, __ATOMIC_RELAXED);
	while (x > cur && !__atomic_compare_exchange_n(&v, &cur, x, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

// Per-boot trace state. submitNs == 0 means "no submit since the last flip-done".
struct Trace {
	Counters c;
	uint64_t submitNs {};
	uint32_t submitFrame {};

	void submitted(uint64_t startNs, uint64_t endNs, uint32_t frameAtStart) {
		add(c.submits);
		const uint64_t d = endNs > startNs ? endNs - startNs : 0;
		add(c.submitDuration[durationBucket(d)]);
		raiseMax(c.submitMaxNs, d);
		__atomic_store_n(&submitFrame, frameAtStart, __ATOMIC_RELAXED);
		__atomic_store_n(&submitNs, startNs, __ATOMIC_RELEASE);
	}
	void vblank(uint32_t armed, uint32_t live) {
		add(c.vblanks);
		if (flipPending(armed, live)) add(c.pendingAtVblank);
	}
	void gt(uint32_t rpstat, uint32_t reasons) {
		add(c.gtSamples);
		const uint32_t mhz = rpstat == UINT32_MAX ? 0 : gtMHz(rpstat);
		if (mhz) { add(c.gtAwake); add(c.gtMHzSum, uint64_t(mhz)); raiseMax(c.gtMHzMax, mhz); }
		if (reasons != UINT32_MAX) for (unsigned b = 0; b < LimitBits; ++b) if (reasons & (1U << b)) add(c.gtLimit[b]);
	}
	void flipDone(uint64_t nowNs, uint32_t frame) {
		add(c.flipDones);
		const uint64_t s = __atomic_exchange_n(&submitNs, uint64_t(0), __ATOMIC_ACQ_REL);
		if (!s || nowNs < s) { add(c.unpaired); return; }
		add(c.flipFrames[frameBucket(framesBetween(__atomic_load_n(&submitFrame, __ATOMIC_RELAXED), frame))]);
		add(c.flipLatency[durationBucket(nowNs - s)]);
	}
	// Copy for publication. Individual fields are atomic; the set is a near-instant snapshot.
	void snapshot(Counters &out) const {
		const uint64_t *src = reinterpret_cast<const uint64_t *>(&c);
		uint64_t *dst = reinterpret_cast<uint64_t *>(&out);
		for (unsigned i = 0; i < sizeof(Counters) / sizeof(uint64_t); ++i) dst[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
	}
};
static_assert(sizeof(Counters) % sizeof(uint64_t) == 0, "published as u64 words");

}
#endif
