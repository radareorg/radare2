.include "macros.inc"
.set R2_ASM_MACRO_TEST 1
.if R2_ASM_MACRO_TEST
    dclw 1,0x1234           ; default word
    twice metpat           # forward reference
.else
    twice
.endif
metpat:
    .byte 0xff
