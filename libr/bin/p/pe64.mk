OBJ_PE64=bin_write_pe64.o ../format/pe/pe64.o ../format/pe/pe64_write.o
OBJ_PE64+=../format/pe/dotnet.o

STATIC_OBJ+=bin_pe64.o ${OBJ_PE64}
TARGET_PE64=bin_pe64.${EXT_SO}

ifeq (${WITHPIC},1)
ALL_TARGETS+=${TARGET_PE64}

${TARGET_PE64}: bin_pe64.shared.o ${OBJ_PE64} ../bstrings.o ../bsymbol.o ../format/go/go.o
	${CC} $(call libname,bin_pe64) ${CFLAGS} $^ $(LINK) $(LDFLAGS)
endif
