OBJ_OFS=fs_ofs.o fs_amiga.o
STATIC_OBJ+=fs_ofs.o
TARGET_OFS=fs_ofs.${EXT_SO}
ALL_TARGETS+=${TARGET_OFS}

${TARGET_OFS}: ${OBJ_OFS}
	${CC} $(call libname,fs_ofs) ${LDFLAGS} ${CFLAGS} -o ${TARGET_OFS} ${OBJ_OFS}
