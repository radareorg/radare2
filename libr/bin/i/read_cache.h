/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_BIN_READ_CACHE_H
#define R_BIN_READ_CACHE_H

#include <r_types.h>
#include <string.h>

typedef struct {
	ut64 base;
	bool valid;
	ut8 data[2048];
} RBinReadPage;

typedef struct r_bin_read_cache_t {
	RBinReadPage pages[256];
} RBinReadCache;

typedef int (*RBinReadAt)(void *user, ut64 addr, ut8 *buf, int len);

// Only cache complete pages during a single read-only pass over the binary.
static inline int r_bin_cached_read_at(RBinReadCache *cache, RBinReadAt read_at, void *user, ut64 addr, ut8 *buf, int len) {
	const size_t size = sizeof (cache->pages[0].data);
	const size_t offset = addr % size;
	if (cache && len > 0 && len <= size - offset) {
		RBinReadPage *page = &cache->pages[(addr / size) % R_ARRAY_SIZE (cache->pages)];
		const ut64 base = addr - offset;
		if (!page->valid || page->base != base) {
			page->base = base;
			page->valid = read_at (user, base, page->data, size) == size;
		}
		if (page->valid) {
			memcpy (buf, page->data + offset, len);
			return len;
		}
	}
	return read_at (user, addr, buf, len);
}

#endif
