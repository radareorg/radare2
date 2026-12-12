NAME=6502.cs graph follows bvs, jsr and both jump forms
FILE=hex://24107004200c10604c0d10ea606c341260
ARGS=-a 6502.cs -m 0x1000
CMDS=<<EOF
af @ 0x1000
afb @ 0x1000
afb @ 0x100c
axq~CALL
EOF
EXPECT=<<EOF
0x00001000 0x00001004 00:0000 4 j 0x00001008 f 0x00001004
0x00001004 0x00001008 00:0000 4
0x00001008 0x0000100b 00:0000 3 j 0x0000100d
0x0000100d 0x00001010 00:0000 3
0x0000100c 0x0000100d 00:0000 1
0x00001004 -> 0x0000100c  CALL:--x
EOF
RUN

NAME=6502.cs indirect jmp reads its pointer with NMOS page wrap
FILE=hex://4808682848684a2a6cff12346012
ARGS=-a 6502.cs
CMDS=<<EOF
om 3 0x12ff 2 11 r-x
om 3 0x1200 1 13 r-x
om 3 0x1234 1 12 r-x
af
afb
axq~DATA
afij~{[0].stackframe}
aei
aer pc=8
aes
aer pc
EOF
EXPECT=<<EOF
0x00000000 0x0000000b 00:0000 11
0x00000008 -> 0x000012ff  DATA:r--
2
0x00001234
EOF
RUN

NAME=6502.cs disassembly advances one byte past an invalid opcode
FILE=hex://02a90160
ARGS=-a 6502.cs
CMDS=pi 3
EXPECT=<<EOF
invalid
lda #0x01
rts
EOF
RUN
