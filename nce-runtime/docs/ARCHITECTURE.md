> Nota 11A: este documento é planejamento anterior. O estado executado está em
> [1. FASE INICIAL - 11A-11I_REPORT.md](1.%20FASE%20INICIAL%20-%2011A-11I_REPORT.md).
> TPIDR físico temporário é permitido dentro do gate assembly que restaura o host antes de C++.

# NS4Android — Arquitetura NCE proposta (após Teste 10)

## Decisão de arquitetura

O objetivo NÃO é criar uma engine do Switch do zero se pudermos reaproveitar um runtime compatível existente. **Linha prioritária de avaliação**: p4g-android / p5r-android, por incorporar loader NCE e um runtime Horizon + NVN→Vulkan (linhagem SwitchGamesRecomp/Wonder). **Segunda linha**: TOTKDroid e BOTWRecompAndroid (linhagem LASRecompAndroid), especialmente HLE, gestão de memória, NVN e engenharia Android. Escolher UMA linha-base depois de avaliar os códigos e as licenças; não colar estruturas/kernel de ambas sem adaptação.

Referências para leitura (fontes públicas, não incluídas neste pacote):
- https://github.com/Brandon04Gonzalez/p4g-android  — `runtime/src/nce/`, `runtime/src/nvn/`, runtime Horizon.
- https://github.com/Brandon04Gonzalez/p5r-android  — NCE, carregamento de múltiplos módulos e problemas práticos de VA/relocations.
- https://github.com/mamcjr/TOTKDroid — NVN/Vulkan e execução ARM64 nativa com Android.
- https://github.com/mamcjr/BOTWRecompAndroid — suporte modo nativo e recompilado, runtime Horizon HLE.
- https://github.com/mamcjr/LASRecompAndroid — referência histórica de emulação Horizon e bibliotecas de suporte.

*Nota:* a referência anterior 'p4au-android' não foi verificada por URL nesta etapa; caso haja repositório concreto, acrescente-o ao estudo sem inventar caminho.

## O que deve ser reaproveitado (após inspeção do código)

| Subproblema | Prioridade para reuso | Contrato a exigir |
| --- | --- | --- |
| NSO -> segmentos e proteção | loader NCE de p4g/p5r | NSO validado por SHA, offsets relativos, W^X |
| MOD0 / DT_RELA / DT_JMPREL / DT_RELR | código NCE de referência; nosso manifesto Teste 10 como oráculo | limites, addends, símbolos definidos/importados, load order |
| Binding intermodular | p4g/p5r | símbolos definidos em módulos distintos, versões, duplicações, weak/strong, sem resolver por nomes apenas |
| Patch de SVC e registradores | nce dos portes | preservar X0..X30, SP, PSTATE, alinhamento, custo de trap |
| TLS/TPIDR* | NCE de referência + fixture Teste 10 | TPIDR físico somente no gate assembly auditado; restaurar o host antes de C++; estado guest lógico |
| Kernel/Horizon/HLE | runtime p4g/p5r OU BOTW/TOTK | serviços por contrato de saída/erro e sincronização real |
| NVN -> Vulkan | base de runtime selecionada | command buffers, sincronização, shaders Maxwell, handles |
| Android build/ADB/logging | referências + scripts existentes | build reproduzível, logs, sem game code no APK |

## Módulos internos propostos

```
include/ns4_nce/
  module_image.hpp       # segmentos, base, entropia, tamanhos e hash
  relocation.hpp         # records validados; imports aguardando bind
  guest_context.hpp      # X0-X30, SP, PC, estado guest TLS e thread
  svc_dispatch.hpp       # Horizon SVC pelo imediato e estado
  event_log.hpp          # checkpoints e divergências
src/
  module_loader.cpp      # reservar VA / mapear / liberar sob demanda
  relocator.cpp          # aplicar tipos testados; especial cuidado com DT_RELR
  symbol_resolver.cpp    # namespace e import/export entre NSOs
  code_patcher.cpp       # SVC/MRS/MSR/CNTVCT em imagem privada, I-cache
  svc_dispatch.cpp      # HLE real progressivo, não retornos de sucesso genéricos
  guest_threads.cpp      # TLS/TLR e transição host/guest
  boot_harness.cpp       # entrada segura e checkpoints de nnosInitialize
  trace.cpp              # registro estável dos offsets por módulo

tests/
  legacy/test10/         # baseline congelada, nunca refatorar primeiro
  integration/           # verificar mesmo vetor que Teste 10
  differential/          # execução Unicorn sob mesmos inputs
```

Esta árvore é proposta, não código já implementado. O bootstrap cria somente pastas e documentos.

## Entrada da próxima inicialização

Com o SDK original verificado, o `nnosInitialize` começa em `SDK+0x339AF0`. Seu prefixo original grava `X0` no global através de `GLOB_DAT` em `SDK+0x339B14`, e chama PLT em `SDK+0x537540` (`+0x339B24`) e `SDK+0x533620` (`+0x339B2C`). **Identificar os dois símbolos pelos registros originais DT_JMPREL antes de executá-los.** Nunca inventar destinos.

O Teste 10 prepara `g_OsBootParamter` via `memcpy` no host; o Teste 11 deverá eliminar ESSA preparação artificial e conferir a escrita realizada pelo produtor original. Primeiro checkpoint: depois de `SDK+0x339B14`, antes do primeiro BL do prefixo. Depois entrar progressivamente em cada PLT com dependências reais, até chegar à cadeia OsResourceManager/ThreadManagerImpl.

## Segurança e invariantes

- Preservar cópia imutável dos NSOs em `private/extracted/exefs`; modificar somente cópias privadas após validar SHA/opcode.
- Seguir RW para aplicar relocações/patches, `__builtin___clear_cache`, depois RX/R/RW, sem RX+W.
- Traps inesperadas = erro com PC e contexto; nunca `return 0` genérico para um SVC desconhecido.
- Host TLS nunca recebe MSR guest. X18 e demais registradores reservados do Android exigem contrato de trampolim explícito.
- Não permitir saltos para endereços triviais brutos como `0x522050`, imports não resolvidos ou faixas não mapeadas.
- Isolar módulos, guardar base real e delta, e usar offsets por módulo nos relatórios.
- Não comprometer fisicamente ~1.2GB BSS do `main` sem necessidade; usar reserva de VA e commit sob demanda, analisando compatibilidade de 39/48 bits.
- Não misturar resultados de fixtures com resultados de startup genuíno.
- Atenção a ramo relativo fora do alcance imediato (far branches) no patcher.
- Não distribuir dumps, NSOs, NCAs, NSP, prod.keys, title.keys ou seções proprietárias em artefatos públicos.
