NAME=r_fs
PCLIBS_PRIVATE=@PKGCFG_LIBZIPLIBS@ @ZSTD_LDFLAGS@
R2DEPS=r_util r_io r_socket r_cons
CFLAGS:=-DR2_PLUGIN_INCORE -Iarch/include -Iarch $(CFLAGS)

include ../config.mk

OBJS=fs.o fs_file.o fs_shell.o
include p/grub/deps.mk

ifeq ($(R2_USE_SQSH),1)
CFLAGS+=$(SQSH_CFLAGS)
LDFLAGS+=$(SQSH_LDFLAGS)
endif

EXTRA_TARGETS=plugins

foo:
	for TARGET in pre plugins ${LIBSO} ${LIBAR} ; do ${MAKE} $$TARGET ; done

# the bundled zlib.h must come before the include paths of the plugins (zstd)
include $(SHLR)/zip/deps.mk
include ${STATIC_FS_PLUGINS}
ifneq ($(filter p/ffs.mk p/ofs.mk,$(STATIC_FS_PLUGINS)),)
STATIC_OBJ+=fs_amiga.o
endif
OBJS+=$(subst ..,p/..,$(subst fs_,p/fs_,$(STATIC_OBJ)))

pre:
	$(MAKE) -C d

re:
	rm -f fs.o libr_fs.so
	$(MAKE)
	rm -f t/fastcall.o
	sudo $(MAKE) install
	$(MAKE) -C t

plugins:
	$(MAKE) -C p all

include ../rules.mk

LINK+=$(BTRFS_LIBS)
