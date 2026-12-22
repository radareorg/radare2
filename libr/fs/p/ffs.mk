OBJ_FFS=fs_ffs.o fs_amiga.o
STATIC_OBJ+=fs_ffs.o
TARGET_FFS=fs_ffs.${EXT_SO}
ALL_TARGETS+=${TARGET_FFS}

${TARGET_FFS}: ${OBJ_FFS}
	${CC} $(call libname,fs_ffs) ${LDFLAGS} ${CFLAGS} -o ${TARGET_FFS} ${OBJ_FFS}
