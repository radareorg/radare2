include ../config.mk

NAME=r_core
PCLIBS_PRIVATE=@LZ4F_LDFLAGS@ @LZMA_LDFLAGS@

R2DEPS=r_config r_cons r_io r_util r_flag r_asm r_arch r_esil
R2DEPS+=r_debug r_bin r_lang r_io r_anal r_bp r_egg
R2DEPS+=r_reg r_search r_syscall r_socket r_fs r_magic r_muta

OBJS=core.o cmd.o cfile.o cconfig.o visual.o cio.o yank.o libs.o agraph.o xpatch.o
OBJS+=fortune.o vasm.o patch.o cbin.o corelog.o rtr.o cmd_api.o cundo.o cproject.o
OBJS+=carg.o canal.o project.o gdiff.o casm.o disasm.o cplugin.o cmd_print_list.o
OBJS+=vmenus.o vmenus_graph.o vmenus_zigns.o zdiff.o citem.o vslides.o clist.o
OBJS+=task.o vmarks.o anal_objc.o core_esil.o esil_factor.o
OBJS+=vmatrix.o prompt.o

CFLAGS+=-DR2_PLUGIN_INCORE -I../../shlr
LDFLAGS+=-lm
LDFLAGS+=${DL_LIBS}
LDFLAGS+=${CLOCK_LDFLAGS}

ifeq ($(shell uname),OpenBSD)
LDFLAGS+=-lpthread
endif

ifeq ($(USE_LIB_MAGIC),1)
LDFLAGS+=${LIBMAGIC}
endif

ifeq ($(HAVE_PKGCFG_LIBLZ4),1)
CFLAGS+=$(LZ4F_CFLAGS) -DHAVE_LZ4FRAME=1
LDFLAGS+=$(LZ4F_LDFLAGS)
endif

ifeq ($(HAVE_PKGCFG_LIBLZMA),1)
CFLAGS+=$(LZMA_CFLAGS) -DHAVE_LZMA=1
LDFLAGS+=$(LZMA_LDFLAGS)
endif

ifeq ($(HAVE_LIBUV),1)
CFLAGS+=${LIBUV_CFLAGS}
LDFLAGS+=${LIBUV_LDFLAGS}
endif

first:: all

include ${STATIC_CORE_PLUGINS}

canal.o: canal_esil.inc.c

STATIC_OBJS=$(addprefix $(LTOP)/core/p/,$(STATIC_OBJ))
OBJS+=$(STATIC_OBJS)
OBJS+=$(EXTERNAL_STATIC_OBJS)

include $(TOP)/shlr/gdb/deps.mk
# include $(LIBR)/util/spp.mk
include $(LTOP)/rules.mk
include $(STOP)/java/deps.mk

cmd.o: cmd_hash.inc.c cmd_debug.inc.c cmd_zign.inc.c cmd_project.inc.c \
	cmd_open.inc.c cmd_meta.inc.c cmd_macro.inc.c cmd_magic.inc.c r/mount.inc.c cmd_eval.inc.c \
	cmd_seek.inc.c cmd_print.inc.c cmd_help.inc.c cmd_anal.inc.c cmd_search.inc.c cmd_log.inc.c \
	cmd_cmp.inc.c cmd_write.inc.c cmd_egg.inc.c cmd_info.inc.c cmd_type.inc.c cmd_flag.inc.c \
	cmd_search_gadget.inc.c cmd_scsearch.inc.c cmd_meta_cld.inc.c r/block.inc.c r/echo.inc.c r/pdc.inc.c r/shell.inc.c r/yank.inc.c

visual.o: visual_tabs.inc.c visual_modes.h

agraph.o cmd.o prompt.o vmatrix.o: visual_modes.h

$(LTOP)/core/p/panels/plugin.o: $(wildcard p/panels/*.inc.c) p/panels/panels.h p/panels/free.h visual_modes.h

disasm.o: disasm_stackptr.inc.c

rtr.o: rtr_http.inc.c rtr_shell.inc.c
