include ../config.mk
include ../../global.mk

NAME=r_bin
PCLIBS_PRIVATE=-lr_shlr
R2DEPS=r_util r_io r_socket r_magic r_syscall r_cons r_muta r_fs

.PHONY: pre

pre: $(LIBSO) $(LIBAR)
	$(MAKE) -C p
	$(MAKE) -C d || true

CFLAGS+=-DR2_PLUGIN_INCORE -Iformat -Imangling

include ${STATIC_BIN_PLUGINS}
include ${STATIC_BIN_XTR_PLUGINS}
include ${STATIC_BIN_LDR_PLUGINS}
include ${STATIC_BIN_DEMANGLE_PLUGINS}
include $(SHLR)/java/deps.mk
include $(LIBR)/magic/deps.mk

STATIC_OBJS=$(sort $(addprefix $(LTOP)/bin/p/, $(STATIC_OBJ)))
OBJS=bin.o addrline.o bin_ldr.o bin_write.o demangle.o demangle_stubs.o
OBJS+=bfilter.o bfile.o bobj.o blang.o bstrings.o bsymbol.o trycatch.o
OBJS+=mangling/java.o
OBJS+=${STATIC_OBJS}
OBJS+=mangling/swift.o
OBJS+=format/swift/swift.o
OBJS+=format/go/go.o
OBJS+=$(EXTERNAL_STATIC_OBJS)
ifeq ($(HAVE_GPERF),1)
OBJS+=d/symclass.o
d/symclass.c:
	$(MAKE) -C d
endif

include $(TOP)/libr/bin/format/pdb/deps.mk
include $(TOP)/libr/bin/format/dwarf/deps.mk
include $(TOP)/libr/rules.mk
