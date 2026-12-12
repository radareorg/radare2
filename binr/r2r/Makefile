BIN=r2r
BINDEPS=r_util r_cons r_asm r_arch
OBJ=load.o run.o
#CFLAGS+=-DALLINC=1

include ../rules.mk
include ../../libr/util/deps.mk

LDFLAGS+=${DL_LIBS}
LDFLAGS+=$(CLOCK_LDFLAGS)
ifeq (,$(filter 1,$(WASM)))
ifeq (,$(filter wasi wasm emscripten,$(COMPILER)))
LDFLAGS+=$(LIBATOMIC)
endif
endif

include ../shlr.mk

r2r.o: interact.inc.c
