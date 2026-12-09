// Host tests for kern_flip_trace.hpp.
#include "kern_flip_trace.hpp"
#include <cassert>
#include <cstdio>
#include <thread>
#include <vector>
using namespace FlipTrace;

int main() {
	assert(durationBucket(0) == 0 && durationBucket(99999) == 0 && durationBucket(100000) == 1);
	assert(durationBucket(1999999) == 3 && durationBucket(2000000) == 4 && durationBucket(16000000) == 7);
	assert(durationBucket(UINT64_MAX) == 7);
	assert(frameBucket(0) == 0 && frameBucket(4) == 4 && frameBucket(5) == 5 && frameBucket(1000) == 5);
	assert(framesBetween(0xFFFFFFFE, 1) == 3);                 // counter wrap
	assert(!flipPending(0x12345000, 0x12345ABC));              // control bits ignored
	assert(flipPending(0x12345000, 0x12346000));

	Trace t;
	// Submit at frame 100, flip-done at frame 101: one refresh, 5 ms.
	t.submitted(1000000, 1200000, 100);
	t.vblank(0x2000, 0x1000);                                   // armed, not yet live
	t.vblank(0x2000, 0x2000);
	t.flipDone(6000000, 101);
	Counters c; t.snapshot(c);
	assert(c.submits == 1 && c.submitDuration[1] == 1 && c.submitMaxNs == 200000);
	assert(c.vblanks == 2 && c.pendingAtVblank == 1);
	assert(c.flipDones == 1 && c.flipFrames[1] == 1 && c.flipLatency[5] == 1 && c.unpaired == 0);
	// A second flip-done without a new submit is unpaired.
	t.flipDone(7000000, 102);
	t.snapshot(c); assert(c.unpaired == 1 && c.flipDones == 2);
	// Slow submit and a late flip (3 refreshes, 40 ms).
	t.submitted(10000000, 30000000, 200);
	t.flipDone(50000000, 203);
	t.snapshot(c);
	assert(c.submitDuration[7] == 1 && c.submitMaxNs == 20000000 && c.flipFrames[3] == 1 && c.flipLatency[7] == 1);
	// Clock going backwards is treated as unpaired, not as a huge latency.
	t.submitted(90000000, 90000001, 300);
	t.flipDone(80000000, 301);
	t.snapshot(c); assert(c.unpaired == 2);

	// GT sampling: 800 MHz = 48 units; PL1 (bit 10) set; RC6 (0) counts as asleep; all-ones read is ignored.
	Trace g;
	g.gt(48U << 11, 1U << 10); g.gt(0, 0); g.gt(57U << 11, (1U << 10) | 1U); g.gt(UINT32_MAX, UINT32_MAX);
	Counters e; g.snapshot(e);
	assert(gtMHz(48U << 11) == 800 && gtMHz(57U << 11) == 950);
	assert(e.gtSamples == 4 && e.gtAwake == 2 && e.gtMHzSum == 1750 && e.gtMHzMax == 950);
	assert(e.gtLimit[10] == 2 && e.gtLimit[0] == 1 && e.gtLimit[1] == 0 && e.schema == 2);
	// Concurrency: submit thread vs "IRQ" thread must not lose counts.
	Trace u;
	std::thread a([&] { for (int i = 0; i < 200000; ++i) u.submitted(uint64_t(i) * 10 + 1, uint64_t(i) * 10 + 5, uint32_t(i)); });
	std::thread b([&] { for (int i = 0; i < 200000; ++i) { u.vblank(1 << 12, 1 << 12); u.flipDone(uint64_t(i) * 10 + 8, uint32_t(i)); } });
	a.join(); b.join();
	Counters d; u.snapshot(d);
	uint64_t frames = 0; for (auto f : d.flipFrames) frames += f;
	assert(d.submits == 200000 && d.vblanks == 200000 && d.flipDones == 200000);
	assert(frames + d.unpaired == d.flipDones);
	puts("flip_trace ok");
	return 0;
}
