OBJ_SM5XXPSEUDO=$(LIBR)/arch/p/sm5xx/pseudo.o
TARGET_SM5XXPSEUDO=parse_sm5xx_pseudo.${EXT_SO}

ALL_TARGETS+=${TARGET_SM5XXPSEUDO}
STATIC_OBJ+=${OBJ_SM5XXPSEUDO}

${TARGET_SM5XXPSEUDO}: ${OBJ_SM5XXPSEUDO}
ifeq ($(CC),cccl)
	${CC} $(call libname,parse_sm5xx_pseudo) -L../../util -llibr_util \
		$(LDFLAGS_SHARED) ${CFLAGS} -o ${TARGET_SM5XXPSEUDO} ${OBJ_SM5XXPSEUDO}
else
	${CC} $(call libname,parse_sm5xx_pseudo) -L../../util -lr_util \
		$(LDFLAGS_SHARED) ${CFLAGS} -o ${TARGET_SM5XXPSEUDO} ${OBJ_SM5XXPSEUDO} $(LINK)
endif
