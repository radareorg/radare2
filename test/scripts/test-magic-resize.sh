#!/bin/sh
# Run after a Make build with the bundled magic library and GNU ld.
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -f "$tmp/check.c" "$tmp/check"; rmdir "$tmp"' EXIT
cat > "$tmp/check.c" <<'EOF'
#include <r_magic.h>
#include <r_util.h>

static void *entries;
static int failures;

void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size) {
	void *ptr = __real_calloc (count, size);
	if (count == MAXMAGIS) {
		entries = ptr;
	}
	return ptr;
}

void *__real_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size) {
	if (ptr && ptr == entries) {
		failures++;
		return NULL;
	}
	return __real_realloc (ptr, size);
}

int main(void) {
	RStrBuf *sb = r_strbuf_new ("");
	int i;
	for (i = 0; i < MAXMAGIS + 1; i++) {
		r_strbuf_appendf (sb, "0\tstring\tKEY%05d\tentry %d\n", i, i);
	}
	char *source = r_strbuf_drain (sb);
	RMagic *ms = r_magic_new (0);
	bool loaded = r_magic_load_buffer (ms, (const ut8 *)source, strlen (source));
	bool ok = !loaded && failures == 1 && ms->maxmagic == MAXMAGIS;
	if (!ok) {
		fprintf (stderr, "loaded=%d failures=%d capacity=%zu\n", loaded, failures, ms->maxmagic);
	}
	r_magic_free (ms);
	free (source);
	return ok? 0: 1;
}
EOF
"${CC:-cc}" -I libr/include -I subprojects/sdb/include "$tmp/check.c" \
	libr/magic/*.o -Wl,--wrap=calloc,--wrap=realloc -L libr/util -lr_util -lm -o "$tmp/check"
LD_LIBRARY_PATH="$PWD/libr/util:${LD_LIBRARY_PATH:-}" "$tmp/check"
