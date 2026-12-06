NAME=6502.cs branch and call targets
FILE=malloc://8192
ARGS=-a 6502.cs
CMDS=<<EOF
wx d0fe @ 0x1000
wx 4c3412 @ 0x1010
wx 6c3412 @ 0x1020
wx 203412 @ 0x1030
wx 7002 @ 0x1040
ao 1 @ 0x1000~^type
ao 1 @ 0x1000~^jump
ao 1 @ 0x1000~^fail
ao 1 @ 0x1010~^type
ao 1 @ 0x1010~^jump
ao 1 @ 0x1020~^type
ao 1 @ 0x1030~^type
ao 1 @ 0x1030~^jump
ao 1 @ 0x1030~^fail
ao 1 @ 0x1040~^type
ao 1 @ 0x1040~^jump
ao 1 @ 0x1040~^fail
EOF
EXPECT=<<EOF
type: cjmp
jump: 0x00001000
fail: 0x00001002
type: jmp
jump: 0x00001234
type: ujmp
type: call
jump: 0x00001234
fail: 0x00001033
type: cjmp
jump: 0x00001044
fail: 0x00001042
EOF
RUN
