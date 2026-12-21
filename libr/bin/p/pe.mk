OBJ_PE=bin_write_pe.o ../format/pe/pe.o ../format/pe/pe_write.o
OBJ_PE+=../format/pe/dotnet.o

STATIC_OBJ+=bin_pe.o ${OBJ_PE}
TARGET_PE=bin_pe.${EXT_SO}

ifeq (${WITHPIC},1)
ALL_TARGETS+=${TARGET_PE}

${TARGET_PE}: bin_pe.shared.o ${OBJ_PE} ../bstrings.o ../bsymbol.o ../format/go/go.o
	${CC} $(call libname,bin_pe) ${CFLAGS} $^ $(LINK) $(LDFLAGS)
endif
