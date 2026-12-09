# Project-NS4Android — NCE Teste 10: TLS guest virtualizado + RET original

## Resultado do Teste 9 usado como ponto de partida

O Teste 9 passou nos 8 cenarios, desde o prologo **original** do `ThreadManagerImpl` (`SDK+0x338540`) ate a parada anterior ao TLS (`SDK+0x3385D0`). O `ThreadType` recebeu handle `0x20001` e ThreadId de 64 bits via as instrucoes originais. O proprio Teste 9 **nao** executou o epilogo/RET de `ThreadManagerImpl`.

## Objetivo do Teste 10

O objetivo e atravessar com seguranca as duas instrucoes do codigo de Switch que acessam registradores do sistema:

```
SDK+3385D0  mrs x8, tpidrro_el0      ; trap BRK na copia privada
SDK+3385D4  ldr x8, [x8, #0x1f0]   ; instrucao ORIGINAL executada
SDK+3385D8  msr tpidr_el0, x8       ; trap BRK na copia privada
SDK+3385DC  ldr x21, [sp, #0x40]    ; epilogo ORIGINAL
SDK+3385E0  ldp x29, x30, [sp, #0x60]
SDK+3385E4  ldp x20, x19, [sp, #0x50]
SDK+3385E8  add sp, sp, #0x70
SDK+3385EC  ret                      ; RET ORIGINAL, nao patchado
```

Uma **TLR guest controlada** e alocada em memoria privada, separada do TLS Android. A trap em MRS coloca em `X8` o endereco TLR, o `LDR` original busca um ponteiro artificial em TLR+`0x1f0`, e a trap em MSR salva o valor numa variavel de TLS *virtual*. O registrador real `TPIDR_EL0` do processo Android **nao e escrito**. Este teste nao estabelece que o TLR artificial corresponde ao layout real do Horizon em todos os casos; o offset e confirmado somente pelo LDR original desta funcao.

O `RET` original, caso alcancado, volta para uma **landing pad RX** independente do SDK e contendo `BRK`. O handler captura registradores e `SP` antes de dar `siglongjmp` para o host. Assim podemos demonstrar o retorno executado de fato, nao apenas a chegada ao offset do `RET`.

## Matriz de 12 execucoes

Quatro combinacoes independentes: bases guest 0x7000000000/0x7100000000 e prioridades 44/63. Tres checkpoints por combinacao:

1. **pre-tls:** para em `SDK+3385D0`, antes do MRS emulado. Deve manter dados e objeto produzidos por tres SVCs originais e construtor original.
2. **post-tls:** emula MRS e MSR, executa `LDR` original e para em `SDK+3385DC`, antes do epilogo. Confirma o valor de TLS virtual e que o TLS Android permanece intacto.
3. **full-return:** emula MRS e MSR, executa o epilogo e o `RET` **originais** e exige chegada a landing pad RX, com SP restaurado e X19/X20/X21/X29 iguais aos valores sentinela introduzidos pelo trampolim de teste.

Um `PASS` de `full-return` **prova apenas o retorno em fluxo controlado**: os tres SVCs Horizon continuam com respostas HLE artificiais, o handle e ThreadId sao fixtures e os imports intermodulares nao estao todos resolvidos. Nao e prova de equivalencia com Unicorn, de `nnosInitialize`, de `nnMain`, de startup do jogo ou de desempenho.

## Arquivos originais utilizados

O `sdk` existente em `~/Project-NS4Android/private/extracted/exefs/sdk`, SHA-256 `8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1`, e lido localmente. O pack de secoes e relocações preserva o mecanismo do Teste 9: `ABS64`, `RELATIVE`, `GLOB_DAT`, `JUMP_SLOT` quando internos, e preserva 16 importacoes externas como pendentes. Os scripts recusam alteracoes inesperadas na assinatura do SDK e opcodes críticos (`SVC`, `MRS`, `LDR`, `MSR`, `RET`). Nao lemos NSP/NCA porque o fechamento deste ThreadManagerImpl usa o SDK ja extraido; isso nao significa que main/rtld/subsdk deixaram de ser necessarios para um jogo completo.

## Execute no Manjaro

```bash
cd /caminho/para/ns4-nce-tls-return-10
unzip ns4-nce-tls-return-10.zip
cd ns4-nce-tls-return-10
python3 test_offline.py
bash run_android.sh
```

No modo somente offline:

```bash
NS4_OFFLINE_ONLY=1 bash run_android.sh
```

O script compila via NDK `28.2.13676358`, usa ADB com serial `<device-serial>` e grava `android_execution.log`. Sobrescreva os padroes via `ANDROID_NDK_HOME`, `ADB_SERIAL`, `NS4_PROJECT_ROOT` ou `SDK_NSO` conforme necessario. Cada cenario e um subprocesso distinto, para evitar contaminacao do mapeamento de um caso para outro.

Nao envie os dados proprietarios `sdk_sections.bin`, NSOs, NSPs, NCAs, tickets, certificados ou chaves. Envie apenas `android_execution.log`, eventual `threadid_validation.json` e mensagens textuais de erro. Nenhum dado do jogo esta no ZIP.

## Validacao anterior ao dispositivo

- Unidade: 9 testes do manifesto de relocações (fixtures sinteticas), aprovados.
- Python: scripts compilam (`py_compile`).
- Bash: sintaxe validada (`bash -n`).
- ARM64: `guest_entry.S` montou com `clang -target aarch64-linux-gnu`.
- C++: sintaxe com Clang `-Werror` e simulacao de `ucontext` AArch64 passou; **nao substitui compilacao real NDK nem execucao no Android**.

## Evolucao apos PASS

1. Instrumentar snapshots de 448 bytes do ThreadType e o estado de registradores no mesmo checkpoint Unicorn/NCE.
2. Examinar o consumidor real do estado TLR e a ABI de threads Horizon em vez de fixar um unico offset em producao.
3. Reproduzir o percurso `nnosInitialize`/`OsResourceManager` em cenarios controlados, resolvendo imports entre modulos e verificando recuperacao de contexto/ABI.
4. Somente depois realizar benchmarks de custo de `SIGTRAP` e comparacao de trabalho entre NCE e recompilador estatico.
