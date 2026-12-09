# NS4Android

Runtime de pesquisa para executar **Naruto Storm 4** (Nintendo Switch) em Android
ARM64, com tradução do ambiente Horizon/NVN para uma camada própria em C++ e
Vulkan. O projeto está em desenvolvimento e **não é jogável**: o menu principal
original ainda não foi alcançado.

O objetivo técnico é chegar ao menu principal original no dispositivo e, depois,
à jogabilidade com frame rate utilizável. Nenhum resultado de FPS ou de
jogabilidade é prometido antes de comprovação física.

## Estado atual

**Fase 2A — GPU FRONTIER — PARCIAL (checkpoint de 09/12/2026).**

- O boot original autentica os seis NSOs e o NPDM, atravessa a inicialização do
  SDK e publica lotes Maxwell pelo `KickoffPb` single-pass.
- A continuidade 1Z exibiu, em snapshots VI verificados no POCO M4 Pro 4G, o
  seletor de idioma, Bandai Namco, CRIWARE e CyberConnect2, e avançou o boot
  `original-title-atlas-complete` até VI671.
- O GPU SCHEDULE da 2A foi aplicado e medido em replay privado; os ganhos
  observados nesse replay **não** são um ganho de FPS end-to-end.
- A execução física mais recente registrou 18 recibos de apresentação do guest,
  fence `49:3558` e `boot_return=0`, mas o FPS caiu a zero depois de
  `WORKER_UNSUPPORTED_HOST_STOP` no worker `0x40004`.
- O draw B197 é recusado com `MAXWELL_SHADER_PROFILE_MISS`. **Título, aviso de
  autosave, menu principal e batalha ainda não foram alcançados.**

O detalhamento, incluindo o que é teste, observação física, hipótese ou plano,
está em [docs/STATUS.md](docs/STATUS.md). O histórico de engenharia está em
[nce-runtime/docs](nce-runtime/docs/).

## Arquitetura

| Componente | Papel |
|---|---|
| `nce-runtime` | Runtime principal: loader NSO/NPDM, NCE ARM64, memória, threads, IPC, RomFS, Maxwell e apresentação Vulkan |
| `nce-runtime/src` | Implementação C++ do runtime, incluindo `vulkan_draw.cpp` e o caminho de replay |
| `nce-runtime/include/nce` | Contratos públicos do runtime e headers Maxwell/NVN |
| `nce-runtime/tests` | Contratos host, testes de integração e fixtures pequenas |
| `nce-runtime/tools` | Replays, probes, validadores e automação de coleta |
| `android/ns4game` | Aplicativo Android atual: superfície Vulkan nativa, overlay FPS/VI e input |
| `android/ns4viewer` | Visualizador histórico de snapshots, mantido para depuração |
| `nce-runtime/docs` | Arquitetura, estado e relatórios consolidados por fase |

O runtime usa Vulkan para o caminho gráfico e uma camada de tradução NVN/Maxwell
própria. Componentes de terceiros efetivamente adaptados estão documentados em
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Build e testes (host)

Pré-requisitos: Linux, CMake 3.22 ou superior e compilador C++20.

```bash
cmake -S nce-runtime -B nce-runtime/build/host
cmake --build nce-runtime/build/host -j"$(nproc)"
ctest --test-dir nce-runtime/build/host --output-on-failure
```

O checkpoint de 09/12/2026 passou **29/29 contratos host**. O build Android
requer SDK, NDK `28.2.13676358` e dependências locais que não são distribuídas;
veja [docs/BUILD_ANDROID.md](docs/BUILD_ANDROID.md).

## Dados do jogo e privacidade

Este repositório **não distribui** ROMFS, ExeFS, NCA, NSP, XCI, firmware, chaves,
tickets, saves, dumps, capturas brutas ou builds do jogo. Para executar qualquer
teste com o título original, o usuário deve possuir uma cópia legítima e mantê-la
fora do Git, em `private/` (ignorado). Os scripts de teste leem esses dados
localmente e não concedem direitos sobre eles.

Snapshots e relatórios de evidência referenciados pela documentação podem estar
em `nce-runtime/build/` ou `nce-runtime/reports/`; esses diretórios são locais e
não fazem parte do repositório público.

## Repositório

- Código-fonte, testes, scripts e documentação: versionados no Git.
- Builds, caches, APKs, keystores e artefatos gerados: mantidos localmente e
  ignorados.
- Dados originais do jogo, chaves, dumps e capturas brutas: nunca versionados.
- Releases: apenas snapshots selecionados e auditados; não há Release binária
  nesta publicação.

Mapa completo em [docs/REPOSITORY_LAYOUT.md](docs/REPOSITORY_LAYOUT.md).

## Licença

Nenhuma licença de redistribuição foi escolhida para o código próprio deste
projeto. Não há `LICENSE` na raiz; portanto, o código original não deve ser
tratado como MIT ou como software de uso irrestrito. Componentes de terceiros
mantêm suas licenças e avisos, listados em
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). A escolha de licença é uma
decisão pendente do proprietário.
