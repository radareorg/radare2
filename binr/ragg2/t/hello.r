# Linux ARM64 with glibc
# ragg2 -x hello.r

: .library "libc.so.6"
: .extern puts
: .extern exit

main@naked() {
	: adr x0, message
	: adr x9, puts_slot
	: ldr x9, [x9]
	: blr x9

	.%x0 = 0;
	: adr x9, exit_slot
	: ldr x9, [x9]
	: blr x9
}

: .data
:puts_slot:
: .uint64 puts
:exit_slot:
: .uint64 exit
:message:
: .asciz "Hello, world!"
