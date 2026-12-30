# The generated XPS build includes this after the upstream plugin's core/deps.mk.
# zlib's config header includes unistd.h when configured for Unix.
ifneq ($(findstring -DR2__UNIX__=1,$(CFLAGS)),)
R2GHIDRA_XPS_CFLAGS+=-DHAVE_UNISTD_H
endif
