# Seleção da referência — Fase 11A

Selecionada a **linhagem comum P4G/P5R**, representada por P4G `3b4ce9e07542b0d20f04b27909f3fc5cce445793`. No P5R `c1ac91102749e2335971aaad658b70f20270feab`, `nce.cpp`, `nce.h`, `nso.cpp` e `nso.h` são byte-idênticos. Não existe diferença funcional entre esses quatro arquivos que justifique escolher um deles por superioridade. HEADs, hashes e diferenças dos demais arquivos: [evidência](../reports/phase11a/reference_file_comparison.json).

Os caminhos e números abaixo são do **P4G nesse commit**. A licença MIT atribui o NCE a BelmanteGu e Brandon. Apenas os trechos indicados foram incorporados; [avisos e licença completa](../THIRD_PARTY_NOTICES.md).

| Componente | Arquivo:função:linha | Licença | Interfaces | Decisão | Risco | Dependências | Aceitação executada |
|---|---|---|---|---|---|---|---|
| Transição | `runtime/src/nce/nce.cpp`: `NCE_SAVE_GPRS:92`, `NCE_SAVE_REST:111`, `NCE_LOAD_REST:157`, `nce_common:230`, `nce_return:269`, `nce_enter:307` | MIT | Contexto, Block TLS, callback | **Adaptado** em `src/transitions.S` | Entrada donor perde X16; falta preservar FPSR/NZCV host; TLS/X18 | Assembly AArch64 e offsets estáticos | 12 casos Android; contexto completo em duas bases |
| Branches/stubs | Mesmo arquivo: `b_to:383`, `adr_to:390`, `ldr_literal:396`, `branch_in_range:451`, `svc_stub:516` | MIT | PC, opcode e pool próximo | **Adaptado** em `encoding.cpp`/`engine.cpp` | B/BL ±128 MiB; ADR/LDR ±1 MiB | Reserva privada RW→RX e cache flush | 45 verificações host; stubs executados no Android |
| Sysregs | Mesmo arquivo: `prepare_module:581` | MIT | Instrução, registrador, contexto | Classificação adaptada; TLS lógico | Não deixar sysreg desconhecido executar silenciosamente | Callback com TLS host restaurado | MRS/MSR originais virtualizados; contadores presentes no patcher, sem alegar cobertura dinâmica deles |
| Escrita de código | Mesmo arquivo: `write_code:506` | MIT | mprotect/I-cache | **Não copiar RWX**; implementação W^X local | Hooks concorrentes não demonstrados | Guest parado durante patch | Sem mapa W+X antes/depois; transições RW/RX explícitas |
| Descompressão | `runtime/src/nce/nso.cpp`: `lz4_block_decompress:26` | MIT | Buffers/tamanhos | **Core real adaptado** em `nso.cpp` | Limites/overlap/overflow | Biblioteca padrão | SDK real e casos truncados/malformados |
| NSO e metadados | `nso.cpp`: `load_nso_bytes:79`; `runtime/include/nx/module.h`: `Reloc:17`, `Symbol:24`, `ModuleInfo:33` | MIT | Segmentos, símbolos, RELA, arrays | Referência para parser endurecido local | Contagem heurística de símbolos; RELR; BSS ampla | SHA, LE explícito, SysV HASH | 36 verificações host com SDK, também ASan/UBSan |
| Linker/imports | `runtime/src/loader.cpp`: `missing_stub:106`, `hle_invoke:226`, `load_modules:302` | MIT | Símbolos/Guest CPU/thunks | **Não importar loader inteiro** | `missing_stub` pode devolver X0=0; relocs desconhecidas podem continuar | Resolver completo adiado | PLT original de `malloc` → erro detalhado, X0 preservado |
| SVC e IPC | `kernel.cpp`: `svc_impl:440`; `ipc.cpp`: `make_service:36`, `Service::handle:43`; `svc_*.cpp` | MIT | CPU, processo, handles, IPC | Referência; **não incorporar kernel** | Defaults podem devolver sucesso genérico | Nesta fase só fixture em `tests/` | SVCs 6/C/25 originais; handler ausente é erro |
| Build e conteúdo | `CMakeLists.txt`: `NX_NCE:68`, Android:223; `game_image.cpp`: `open_image:45` | MIT; dependências separadas | NDK/NativeActivity/game glue | CMake mínimo próprio; conteúdo por path | Build donor exige game glue e camadas adicionais | NDK instalado, libc++ estática | ELF ARM64 executado; sem NSO embutido |
| Gráficos | `nvn/nvn_device.cpp`: `nvnDeviceGetInteger:122`; `nvn_shaders.cpp`; `nvn_vk.cpp`; caminhos relativos a `runtime/src/` | MIT e terceiros | NVN, Vulkan, shaders | **Adiado**, auditoria abaixo | Versão NVN e recursos do dispositivo não comprovados | Nenhuma dependência gráfica instalada | Somente inventário estático; nenhum renderer validado |

## Diferenças e dependências

P4G acrescenta diagnóstico ao `loader.cpp` e `current_cpu_or_null` ao `kernel.cpp`, mas conserva os defaults problemáticos. `ipc.cpp`, `module.h` e vários `svc_*.cpp` também são idênticos ao P5R. Os testes donor identificados concentram-se em seleção de GPU, tiling, ASTC e shaders; não substituem a regressão NCE NS4.

P4G/P5R não têm gitlinks ou `.gitmodules` nos commits examinados. BOTW/TOTK têm gitlink de adrenotools `8fae8ce254dfc1344527e05301e43f37dea2df80`; nada foi atualizado. A fatia incorporada exige somente C++20/assembly, NDK e biblioteca padrão. **Nenhuma dependência foi instalada.** Não foram incorporados adrenotools, SDL3, shaderc, .NET, Opus ou FFmpeg. Suas licenças não são substituídas pela MIT do runtime; serão revistas se houver incorporação futura.

## Contexto, TLS e sinais

O TPIDR físico temporário é parte do mecanismo assembly auditado. O gate restaura TPIDR/X18/FPCR/FPSR/NZCV host antes de C++; os sysregs guest são valores lógicos no `Context`. A entrada e o resume restauram X16/X17 através de veneer. O frame host de `0x270` salva Q0–Q31; isso não transforma a API C++ numa ABI que preserve registradores host caller-saved.

Há um único contexto ativo global. A instalação de handlers é explícita e process-wide; o handler fatal restaura TLS antes de C e encerra, sem recuperar nem avançar o guest. O teste de STR original em NULL terminou com SIGSEGV e diagnóstico do PC esperado. Isso não prova segurança universal de sinais assíncronos, Bionic, JNI, unwind ou multithreading.

## Outras linhagens

BOTW `f8e6071c529455673b235ca8c28641ab997646af`: `runtime/native.c`/`native_gate.S` usam lookup pelo TP host, outro CPU/kernel e modelo guest==host. `runtime/main.c:177` liga bootstrap/NSP/RomFS/NPDM; `services/fs.c` não comprova prontidão da ROMFS NS4.

TOTK `58d39a563df0291e86218f7b7cf3b3ee72e24e13`: `runtime/loader.c` tem GNU hash/RELR e build ID, mas outra representação CPU/kernel. O build Android efetivo está em `android/totkrecompandroid/app/src/main/cpp/CMakeLists.txt`. SDL3/shaderc/volk/VMA/ImGui, adrenotools e game glue tornam a integração maior. **Referência/deferir**; não misturar os runtimes. Roots MIT, dependências com licenças próprias.

## Risco gráfico antecipado

O scan dos seis módulos identifica exports SDK `nvnBootstrapLoader`, `nvnBootstrapLoaderInternal` e Devtools, imports de bootstrap no main/subsdk2 e utilitários NVN/movie/gralloc no subsdk0. [Evidência](../reports/phase11a/graphics_static_recon.json). Isso não estabelece versão exata NVN, layout de objetos, proc tables executadas ou módulos indispensáveis.

A versão 55.15 citada pelo donor é de Wonder, **não verificada para NS4**. O Android declarou Vulkan 1.1, level 1/compute e driver Mali; não executamos consulta de capacidades Vulkan. Permanecem riscos de Maxwell→SPIR-V, tiling/formatos BC/ASTC, reflexão/cache, render passes, subgroups e indirect draws. Não há primeira imagem, shader NS4 ou compatibilidade gráfica demonstrada.
