#ifndef R_FLAG_PRIVATE_H
#define R_FLAG_PRIVATE_H

#include <r_flag.h>
#include "../util/str_priv.h"

// Plugins parse operands. Keep signature and string punctuation in display text only.
static inline R_UNOWNED char *flag_item_name(const RFlag *f, const RFlagItem *item, bool display) {
	char *real = item->realname;
	if (!f->realnames || !real || real == item->name) {
		return item->name;
	}
	const char *extra = display? " ()[],*+-/\"": " ";
	if (display && (item->demangled || (*real == '"' && item->space && !strcmp (item->space->name, "strings")))) {
		extra = " ()[],*+-/\"<>&!%\\";
	}
	const char *p;
	for (p = real; *p; p++) {
		if (r_name_validate_char (*p) || strchr (extra, *p)) {
			continue;
		}
		int len = name_utf8_size (p);
		if (!len) {
			return item->name;
		}
		p += len - 1;
	}
	return real;
}

#endif
