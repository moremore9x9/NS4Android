// A primeira instrução de um handler guest não entra em C com TLS/X18 guest.
.text
.p2align 4
.global ns4_nce_signal_entry
.hidden ns4_nce_signal_entry
.type ns4_nce_signal_entry,%function
ns4_nce_signal_entry:
    // Altstack privada alinhada, não TLS C++ nem ponteiro global da main.
    mov x9,sp
    and x9,x9,#0xffffffffffff0000
    ldr x10,[x9]
    movz x11,#0x5354
    movk x11,#0x4947,lsl #16
    movk x11,#0x4553,lsl #32
    movk x11,#0x4e43,lsl #48
    cmp x10,x11
    b.eq 2f
    mov x9,#0
    b 3f
2:  ldr x9,[x9,#8]
3:
    mov x3,x9
    cbz x9,1f
    ldr x10,[x9,#0x108]
    msr tpidr_el0,x10
    ldr x18,[x9,#0x130]
    ldr x10,[x9,#0x158]
    msr fpcr,x10
    ldr x10,[x9,#0x160]
    msr fpsr,x10
1:  b ns4_nce_signal_fatal
.size ns4_nce_signal_entry,.-ns4_nce_signal_entry
// SIGUSR2 is opt-in for continuous captures. No C++ is entered with guest TLS.
// Preserve the *interrupted* TPIDR and X18 for sigreturn; the kernel restores
// GPRs, NZCV and SIMD/FP from ucontext. Do not modify ucontext or guest PC.
.p2align 4
.global ns4_nce_sample_entry
.hidden ns4_nce_sample_entry
.type ns4_nce_sample_entry,%function
ns4_nce_sample_entry:
    mov x9,sp
    and x9,x9,#0xffffffffffff0000
    ldr x10,[x9]
    movz x11,#0x5354
    movk x11,#0x4947,lsl #16
    movk x11,#0x4553,lsl #32
    movk x11,#0x4e43,lsl #48
    cmp x10,x11
    b.ne 9f
    ldr x3,[x9,#8]
    cbz x3,9f
    stp x19,x20,[sp,#-32]!
    str x30,[sp,#16]
    mrs x19,tpidr_el0
    mov x20,x18
    mov x4,x19
    ldr x10,[x3,#0x108]
    msr tpidr_el0,x10
    ldr x18,[x3,#0x130]
    bl ns4_nce_sample_context
    msr tpidr_el0,x19
    mov x18,x20
    ldr x30,[sp,#16]
    ldp x19,x20,[sp],#32
9:  ret
.size ns4_nce_sample_entry,.-ns4_nce_sample_entry
.section .note.GNU-stack,"",%progbits
