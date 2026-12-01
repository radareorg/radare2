#!/usr/bin/env -S rasm2 -x
# Linux ARM64
.library "libc.so.6"
.extern printf
.extern exit

adr x0, message
adr x9, printf_slot
ldr x9, [x9]
blr x9

mov x0, 0
adr x9, exit_slot
ldr x9, [x9]
blr x9

.data
printf_slot:
.uint64 printf
exit_slot:
.uint64 exit
message:
.asciz "Hello, world!\n"
