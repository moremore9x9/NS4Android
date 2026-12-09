// Adaptado de P4G/P5R runtime/src/nce/nce.cpp, commit3b4ce9e07542b0d20f04b27909f3fc5cce445793.
// Copyright (c)2026 BelmanteGu; Copyright (c)2026 Brandon. Licença MIT emthird_party/notices/P4G-MIT.txt.
// Alterações NS4: hostFPSR/NZCV, todosQhost, saída stop explícita; entryStub restauraX16/X17.

.text
.equ TP_HOST_TP, 0x108
.equ TP_GUEST_TPIDR, 0x110
.equ TP_GUEST_TPIDRRO, 0x118
.equ TP_CTX, 0x120
.equ TP_HOST_SP, 0x128
.equ TP_HOST_X18, 0x130
.equ TP_TARGET, 0x138
.equ TP_X16, 0x140
.equ TP_DISPATCH, 0x150
.equ TP_HOST_FPCR, 0x158
.equ TP_HOST_FPSR, 0x160
.equ TP_HOST_NZCV, 0x168
.equ TP_STOP, 0x170


.macro NS4_NCE_SAVE_GPRS b
    stp x2, x3, [\b, #16]
    stp x4, x5, [\b, #32]
    stp x6, x7, [\b, #48]
    stp x8, x9, [\b, #64]
    stp x10, x11, [\b, #80]
    stp x12, x13, [\b, #96]
    stp x14, x15, [\b, #112]
    stp x18, x19, [\b, #144]
    stp x20, x21, [\b, #160]
    stp x22, x23, [\b, #176]
    stp x24, x25, [\b, #192]
    stp x26, x27, [\b, #208]
    stp x28, x29, [\b, #224]
    str x30, [\b, #240]
.endm



.macro NS4_NCE_SAVE_REST
    add x2, x20, #256
    stp q0, q1, [x2, #0]
    stp q2, q3, [x2, #32]
    stp q4, q5, [x2, #64]
    stp q6, q7, [x2, #96]
    stp q8, q9, [x2, #128]
    stp q10, q11, [x2, #160]
    stp q12, q13, [x2, #192]
    stp q14, q15, [x2, #224]
    stp q16, q17, [x2, #256]
    stp q18, q19, [x2, #288]
    stp q20, q21, [x2, #320]
    stp q22, q23, [x2, #352]
    stp q24, q25, [x2, #384]
    stp q26, q27, [x2, #416]
    stp q28, q29, [x2, #448]
    stp q30, q31, [x2, #480]
    mrs x3, nzcv
    ubfx w4, w3, #31, #1
    strb w4, [x20, #768]
    ubfx w4, w3, #30, #1
    strb w4, [x20, #769]
    ubfx w4, w3, #29, #1
    strb w4, [x20, #770]
    ubfx w4, w3, #28, #1
    strb w4, [x20, #771]
    mrs x4, fpsr
    str x4, [x20, #784]
    mrs x3, fpcr
    str x3, [x20, #776]
    ldr x4, [x19, #TP_GUEST_TPIDR]
    str x4, [x20, #792]
    ldr x4, [x19, #TP_GUEST_TPIDRRO]
    str x4, [x20, #800]
    ldr x4, [x19, #TP_HOST_FPCR]
    cmp x3, x4
    b.eq 1f
    msr fpcr, x4
1:
    ldr x4, [x19, #TP_HOST_TP]
    msr tpidr_el0, x4
    ldr x18, [x19, #TP_HOST_X18]
    ldr x4, [x19, #TP_HOST_FPSR]
    msr fpsr, x4
    ldr x4, [x19, #TP_HOST_NZCV]
    msr nzcv, x4
.endm


.macro NS4_NCE_LOAD_REST
    ldr x3, [x20, #792]
    str x3, [x19, #TP_GUEST_TPIDR]
    ldr x3, [x20, #800]
    str x3, [x19, #TP_GUEST_TPIDRRO]
    mrs x3, fpcr
    ldr x4, [x20, #776]
    cmp x3, x4
    b.eq 1f
    msr fpcr, x4
1:
    ldr x4, [x20, #784]
    msr fpsr, x4
    ldrb w3, [x20, #768]
    ldrb w4, [x20, #769]
    orr w3, w4, w3, lsl #1
    ldrb w4, [x20, #770]
    orr w3, w4, w3, lsl #1
    ldrb w4, [x20, #771]
    orr w3, w4, w3, lsl #1
    lsl w3, w3, #28
    msr nzcv, x3
    add x2, x20, #256
    ldp q0, q1, [x2, #0]
    ldp q2, q3, [x2, #32]
    ldp q4, q5, [x2, #64]
    ldp q6, q7, [x2, #96]
    ldp q8, q9, [x2, #128]
    ldp q10, q11, [x2, #160]
    ldp q12, q13, [x2, #192]
    ldp q14, q15, [x2, #224]
    ldp q16, q17, [x2, #256]
    ldp q18, q19, [x2, #288]
    ldp q20, q21, [x2, #320]
    ldp q22, q23, [x2, #352]
    ldp q24, q25, [x2, #384]
    ldp q26, q27, [x2, #416]
    ldp q28, q29, [x2, #448]
    ldp q30, q31, [x2, #480]
    msr tpidr_el0, x19
    ldr x2, [x20, #248]
    mov sp, x2
.endm


.macro NS4_NCE_LOAD_GPRS with16
    ldp x0, x1, [x20, #0]
    ldp x2, x3, [x20, #16]
    ldp x4, x5, [x20, #32]
    ldp x6, x7, [x20, #48]
    ldp x8, x9, [x20, #64]
    ldp x10, x11, [x20, #80]
    ldp x12, x13, [x20, #96]
    ldp x14, x15, [x20, #112]
.if \with16
    ldp x16, x17, [x20, #128]
.endif
    ldr x18, [x20, #144]
    ldp x21, x22, [x20, #168]
    ldp x23, x24, [x20, #184]
    ldp x25, x26, [x20, #200]
    ldp x27, x28, [x20, #216]
    ldp x29, x30, [x20, #232]
    ldp x19, x20, [x20, #152]
.endm

.p2align 4
.globl ns4_nce_region_start
.hidden ns4_nce_region_start
ns4_nce_region_start:

.globl ns4_nce_common
.hidden ns4_nce_common
ns4_nce_common:
    stp x0, x1, [sp, #-16]!
    mrs x0, tpidr_el0
    ldr x1, [x0, #TP_CTX]
    NS4_NCE_SAVE_GPRS x1
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #0]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #128]
    mov x2, sp
    str x2, [x1, #248]
    mov x19, x0
    mov x20, x1
    mov w21, w16
    mov x22, x17
    ldr x23, [x20, #240]
    NS4_NCE_SAVE_REST
    ldr x24, [x19, #TP_HOST_SP]
    mov sp, x24
    mov x0, x19
    mov w1, w21
    ldr x9, [x19, #TP_DISPATCH]
    blr x9
    str x24, [x19, #TP_HOST_SP]
    ldr x9, [x19, #TP_STOP]
    cbnz x9, ns4_nce_host_return
    NS4_NCE_LOAD_REST
    tbnz w21, #31, 2f
    str x23, [x20, #240]
    NS4_NCE_LOAD_GPRS 1
    ret
2:
    ldp x2, x3, [x20, #128]
    stp x2, x3, [x19, #TP_X16]
    mov x17, x22
    NS4_NCE_LOAD_GPRS 0
    br x17

.p2align 4
.globl ns4_nce_return
.hidden ns4_nce_return
ns4_nce_return:
    stp x0, x1, [sp, #-16]!
    mrs x0, tpidr_el0
    ldr x1, [x0, #TP_CTX]
    NS4_NCE_SAVE_GPRS x1
    stp x16, x17, [x1, #128]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x1, #0]
    mov x2, sp
    str x2, [x1, #248]
    mov x19, x0
    mov x20, x1
    NS4_NCE_SAVE_REST
ns4_nce_host_return:
    ldr x2, [x19, #TP_HOST_SP]
    mov sp, x2
    ldr x3, [sp, #0x260]
    str x3, [x19, #TP_HOST_SP]
    ldr x9, [x19, #TP_HOST_FPCR]
    msr fpcr, x9
    ldr x9, [x19, #TP_HOST_FPSR]
    msr fpsr, x9
    ldr x9, [x19, #TP_HOST_NZCV]
    msr nzcv, x9
    ldp x19, x20, [sp, #0x00]
    ldp x21, x22, [sp, #0x10]
    ldp x23, x24, [sp, #0x20]
    ldp x25, x26, [sp, #0x30]
    ldp x27, x28, [sp, #0x40]
    ldp x29, x30, [sp, #0x50]
    ldp q0, q1, [sp, #0x60]
    ldp q2, q3, [sp, #0x80]
    ldp q4, q5, [sp, #0xa0]
    ldp q6, q7, [sp, #0xc0]
    ldp q8, q9, [sp, #0xe0]
    ldp q10, q11, [sp, #0x100]
    ldp q12, q13, [sp, #0x120]
    ldp q14, q15, [sp, #0x140]
    ldp q16, q17, [sp, #0x160]
    ldp q18, q19, [sp, #0x180]
    ldp q20, q21, [sp, #0x1a0]
    ldp q22, q23, [sp, #0x1c0]
    ldp q24, q25, [sp, #0x1e0]
    ldp q26, q27, [sp, #0x200]
    ldp q28, q29, [sp, #0x220]
    ldp q30, q31, [sp, #0x240]
    add sp, sp, #0x270
    ret

.p2align 4
.globl ns4_nce_region_end
.hidden ns4_nce_region_end
ns4_nce_region_end:

.p2align 4
.globl ns4_nce_enter
.hidden ns4_nce_enter
ns4_nce_enter:
    hint #34
    mrs x9, nzcv
    str x9, [x0, #TP_HOST_NZCV]
    mrs x9, fpsr
    str x9, [x0, #TP_HOST_FPSR]
    sub sp, sp, #0x270
    stp x19, x20, [sp, #0x00]
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    stp x27, x28, [sp, #0x40]
    stp x29, x30, [sp, #0x50]
    stp q0, q1, [sp, #0x60]
    stp q2, q3, [sp, #0x80]
    stp q4, q5, [sp, #0xa0]
    stp q6, q7, [sp, #0xc0]
    stp q8, q9, [sp, #0xe0]
    stp q10, q11, [sp, #0x100]
    stp q12, q13, [sp, #0x120]
    stp q14, q15, [sp, #0x140]
    stp q16, q17, [sp, #0x160]
    stp q18, q19, [sp, #0x180]
    stp q20, q21, [sp, #0x1a0]
    stp q22, q23, [sp, #0x1c0]
    stp q24, q25, [sp, #0x1e0]
    stp q26, q27, [sp, #0x200]
    stp q28, q29, [sp, #0x220]
    stp q30, q31, [sp, #0x240]
    ldr x2, [x0, #TP_HOST_SP]
    str x2, [sp, #0x260]
    mov x2, sp
    str x2, [x0, #TP_HOST_SP]
    mrs x2, tpidr_el0
    str x2, [x0, #TP_HOST_TP]
    str x18, [x0, #TP_HOST_X18]
    mrs x2, fpcr
    str x2, [x0, #TP_HOST_FPCR]
    mov x19, x0
    ldr x20, [x19, #TP_CTX]
    NS4_NCE_LOAD_REST
    ldr x16, [x19, #TP_TARGET]
    ldr x17, [x20, #136]
    NS4_NCE_LOAD_GPRS 0
    br x16
.section .note.GNU-stack,"",%progbits
