// Entrar em SDK+0x338540, incluindo o prologo original da funcao.
// Nao retorna por ABI C: o BRK de diagnostico usa siglongjmp.
.text
.p2align 2
.global ns4_guest_entry
.type ns4_guest_entry, %function
ns4_guest_entry:
    mov x9, x0             // base do codigo original do ThreadManagerImpl
    mov x10, x1            // SP entry (16B aligned)
    ldr x0, [x2, #0]       // argumento X0 (fixture)
    ldr x1, [x2, #8]       // argumento X1: ThreadType*
    // Injetar sentinelas callee-saved verificaveis no retorno original.
    mov x19, #0x1919
    mov x20, #0x2020
    mov x21, #0x2121
    mov x29, #0x2929
    ldr x30, [x2, #16]      // LR = landing pad RX (BRK)
    mov sp, x10
    br x9
.size ns4_guest_entry, . - ns4_guest_entry
