#!/usr/bin/env -S rasm2 -x
# macOS ARM64
.extern _printf, "/usr/lib/libSystem.B.dylib"
.extern _exit, "/usr/lib/libSystem.B.dylib"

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
.uint64 _printf
exit_slot:
.uint64 _exit
message:
.asciz "Hello, world!\n"
