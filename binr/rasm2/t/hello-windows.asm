#!/usr/bin/env -S rasm2 -x
# Windows x86-64
.library "msvcrt.dll"
.extern printf
.extern exit

sub rsp, 0x28
.hex 488d0d # lea rcx, [rip + disp32]
.int32 message - after_message
after_message:
.hex ff15 # call [rip + disp32]
.int32 printf_slot - after_printf
after_printf:
xor ecx, ecx
.hex ff15 # call [rip + disp32]
.int32 exit_slot - after_exit
after_exit:
int3

.data
printf_slot:
.uint64 printf
exit_slot:
.uint64 exit
message:
.asciz "Hello, world!\n"
