#ifndef R_DEBUG_BP_INDEX_H
#define R_DEBUG_BP_INDEX_H

#include <r_vec.h>

R_VEC_TYPE (RDebugBpIndex, ut64);

// Also report the insertion position on a miss.
static inline bool bp_index_find(const RDebugBpIndex *index, ut64 addr, size_t *pos) {
	const ut64 *addrs = R_VEC_START_ITER (index);
	size_t low = 0;
	size_t high = RDebugBpIndex_length (index);
	while (low < high) {
		const size_t mid = low + (high - low) / 2;
		if (addrs[mid] == addr) {
			if (pos) {
				*pos = mid;
			}
			return true;
		}
		if (addrs[mid] < addr) {
			low = mid + 1;
		} else {
			high = mid;
		}
	}
	if (pos) {
		*pos = low;
	}
	return false;
}

static inline bool bp_index_update(RDebugBpIndex *index, ut64 addr, bool set) {
	size_t pos;
	if (bp_index_find (index, addr, &pos)) {
		if (!set) {
			RDebugBpIndex_remove (index, pos);
		}
		return true;
	}
	if (!set) {
		return false;
	}
	ut64 *last = RDebugBpIndex_emplace_back (index);
	if (!last) {
		return false;
	}
	ut64 *at = R_VEC_START_ITER (index) + pos;
	memmove (at + 1, at, (last - at) * sizeof (ut64));
	*at = addr;
	return true;
}

#endif
