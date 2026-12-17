# Align the stack of new threads for riscv64gc-unknown-linux-musl test builds.
#
# The musl that ships with the Rust target (1.2.5) starts every new thread
# (pthread_create, posix_spawn) through a riscv64 __clone that does not
# round the stack pointer down to 16 bytes, as the RISC-V psABI requires.
# Depending on the size of the executable's thread-local storage, threads
# then run with the stack pointer at 8 modulo 16. LLVM addresses 16-byte
# aligned stack slots with OR instead of ADD, so code that is correct on
# its own writes to the wrong bytes: in the workspace tests, ring (used
# through rustls and rcgen) produced wrong AES-GCM tags and rejected keys.
# musl 1.2.6 aligns the pointer in __clone itself.
#
# Linked with `--wrap=__clone` (scripts/ci/musl-riscv64-build.sh), the C
# library's calls reach this function, which aligns the pointer and goes on
# to the original. With a fixed musl the extra alignment changes nothing.
	.text
	.globl	__wrap___clone
	.type	__wrap___clone, %function
__wrap___clone:
	andi	a1, a1, -16
	tail	__real___clone
	.size	__wrap___clone, .-__wrap___clone
	.section	.note.GNU-stack,"",%progbits
