include ../../config.mk
include ../../../mk/platform.mk

CFLAGS+=-I$(LIBR)/include -Wall -shared ${PIC_CFLAGS} ${LDFLAGS_LIB} ${LDFLAGS_LINKPATH}..
GRUB=$(LIBR)/fs/p/grub/libgrub.a
#CFLAGS+=-I../../include
LDFLAGS+=${LINK}

ifeq ($(WITHPIC),1)
all:

include $(SHLR)/zip/deps.mk

#FILESYSTEMS=hfs.mk iso9660.mk jfs.mk
#FILESYSTEMS=hfsplus.mk
FILESYSTEMS=btrfs.mk ext2.mk fat.mk ntfs.mk reiserfs.mk tar.mk ubifs.mk udf.mk ufs2.mk ufs.mk xfs.mk hfs.mk tmp.mk apfs.mk fatmacho.mk fossil.mk sep64.mk p9.mk
FILESYSTEMS+=ffs.mk ofs.mk squashfs.mk
FILESYSTEMS+=omflib.mk
include $(FILESYSTEMS)

ifeq ($(R2_USE_SQSH),1)
CFLAGS+=$(SQSH_CFLAGS)
LDFLAGS+=$(SQSH_LDFLAGS)
endif
clean:
	-rm -f *.${EXT_SO} *.o ${STATIC_OBJ}

mrproper: clean
	-rm -f *.d ../arch/*/*/*.d

.PHONY: all clean mrproper
else
all clean mrproper:

.PHONY: all clean mrproper
endif
