# Baseline legado Teste10 — Fase11A

A fonte original foi localizada em `external:legacy-test10/`.
Os nove arquivos em `source/` são cópias byte-idênticas, com permissão0444 e
SHA-256 em [SOURCE_MANIFEST.json](SOURCE_MANIFEST.json). C++/assembly e os scripts
originais não foram corrigidos nem reescritos. O `run_android.sh` original contém
um serial histórico; **não é executado pelo runner novo**, que detecta o device.

## Reprodução

Da raiz do projeto:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 nce-runtime/tools/run_legacy_test10.py
```

O runner escolhe o único Android ARM64 autorizado encontrado por `adb devices -l`.
Quando houver mais de um candidato, informar `--serial` com o serial descoberto.
`--ndk` e `--sdk` podem selecionar caminhos explicitamente. O SDK deve ter SHA
`8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1`, caso contrário
aborta antes de gerar os pacotes. `--host-only` executa os contratos offline e
cross-compila, mas registra os12 casos Android como BLOCKED/não executados.

Nenhum arquivo é escrito em Downloads ou `private/`. Cada execução cria saída
nova em `nce-runtime/reports/phase11a/baseline/<UTC>/`, com uma pasta `work/` para
os artefatos derivados. O pacote `sdk_sections.bin` contém bytes proprietários,
fica apenas nos reports locais ignorados pelo Git e não deve ser distribuído.
O device recebe somente o executável e esse pacote num diretório dedicado em
`/data/local/tmp/ns4-11a-legacy/<UTC>/`. Não há download de assets.

## Resultado observado nesta sessão

A rodada `reports/phase11a/baseline/20261109T090300Z/summary.json` contém:

- 12/12 cenários Android PASS, zeroFAIL/BLOCKED, cada um em processo distinto.
- Bases de argumento70/71, prioridades44/63, modospre-tls/post-tls/full-return.
- Nove testes unitários de relocação offline; contrato original de wrappers/TLS,
  empacotamento do SDK e31.881 relocações internas aprovados;16 casos pendentes.
- Build real NDK28.2.13676358/Clang19.0.1, targetAndroid28, O2, PIE,
  frame-pointer e STLestática. ELF AArch64 e dependências inspecionados.
- Device descoberto automaticamente, Android13/API33, ARM64, páginas4096.
- Código original, cópia e SDK com hashes inalterados ao final.

Cada caso guarda argv, dataUTC, stdout, stderr, status ADB e **exit remoto
capturado explicitamente**. O statusPASS exige ambos os exits zero, a linhaPASS
original correta e os campos observáveis esperados; não depende de log histórico.
O serial registrado no relatório é o resultado da descoberta, não um default.

## Contrato normalizado e limites

[OBSERVATION_CONTRACT.json](OBSERVATION_CONTRACT.json) descreve o que realmente é
verificado pelo programa original. Os campos `observation` dos12 casos registram
SP/LR/PC, SVCs, handle, ThreadId64, guards e hostTLS conforme stdout e assertions.

O argumento chamado guest-base no legado **não fixa a base do SDK**. O SDK usa
`mmap(nullptr)`; aquele argumento escolhe a memória preferida da chamada. O
original ainda permite fallback para VA alternativa nessa memória. Os reports
registram os endereços efetivos e se a stack foi exata, sem reclassificá-los como
colocação firmware autêntica.

A entradaassembly não chama o guest complexo por ABI C++ normal: desvia com BR,
e a saída BRK faz `siglongjmp` para o host. A captura do legado tem31GPR/SP/PC e
PSTATE internamente, mas somente parte é exposta/verificada. O retorno completo
asserta X19/X20/X21/X29, SP/LR e landingpadRX. **X18, SIMD/FPCR/FPSR, memória
integral do ThreadType e GPRs arbitrários não têm comparação integral neste
baseline.** A nova API NCE precisa ampliar seus próprios contratos; esses campos
não podem ser inventados retrospectivamente para o teste legado.

QueryMemory escreve40bytesMemoryInfo pela fixture; o wrapper original escreve
PageInfo. GetThreadPriority e GetThreadId retornam registradores; os wrappers
originais fazem suas stores. O ThreadId64 e handle são fixtures, não resultados
observados no kernel Nintendo. MRS/MSR guest são BRKs privados, TPIDR físico host
não é escrito. A comparação hostTLSantes/depois e guards passou no escopo testado.
Isso não prova SDKstartup, nnosInitialize, multi-NSO, equivalênciaUnicorn ou
jogabilidade, nem torna SIGTRAP um mecanismo aprovado para o runtime integrado.
