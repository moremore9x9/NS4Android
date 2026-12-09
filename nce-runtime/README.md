# NS4Android — runtime NCE para Naruto Storm 4 (Switch → Android)

Runtime experimental **C++20/assembly AArch64** para executar, em dispositivos Android ARM64, o código ARM64 original de *Naruto Shippuden: Ultimate Ninja Storm 4 Road to Boruto* (versão Nintendo Switch), por **Native Code Execution (NCE)**. O objetivo é chegar à primeira batalha jogável e, posteriormente, a uma aplicação Android autônoma. Não se trata de uma recompilação integral do jogo para C/C++.

**Estado verificado em 09/12/2026: Fase 2A (GPU FRONTIER) — PARCIAL.** O boot original parte de `rtld+0`, autentica os seis NSOs e o NPDM e atravessa a inicialização do SDK. A continuidade 1Z exibiu, por snapshots verificados do VI, o seletor de idioma, Bandai Namco, CRIWARE e CyberConnect2. A publicação transacional de `KickoffPb` pelo single-pass Vulkan está integrada; o GPU SCHEDULE da 2A foi aplicado e medido em replay privado. **Título, aviso de autosave, menu principal e batalha ainda não foram alcançados.** A observação física mais recente parou no draw B197 sem perfil de recursos Maxwell (`MAXWELL_SHADER_PROFILE_MISS`), depois da fence `49:3558`, com o worker `0x40004` em `WORKER_UNSUPPORTED_HOST_STOP`.

## Documentos

- [PROJECT_STATE.md](docs/PROJECT_STATE.md) — estado por fase, decisões e fronteiras históricas.
- [NS4ANDROID_HANDOFF.md](docs/NS4ANDROID_HANDOFF.md) — checkpoint operacional da continuidade.
- [INTERMEDIATE_1Z_REPORT.md](docs/INTERMEDIATE_1Z_REPORT.md) — relatório da continuidade 1Z.
- Relatórios consolidados: [11A–11I](docs/1.%20FASE%20INICIAL%20-%2011A-11I_REPORT.md) · [11J–11Z](docs/2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [11AA–1N](docs/3.%20FASE%20INTERMEDI%C3%81RIA%20-%2011AA-INTERMEDIARIA_1N_v3_REPORT.md) · [1O–1Y](docs/4.%20FASE%20INTERMEDI%C3%81RIA%20-%20INTERMEDIARIA_1O-INTERMEDIARIA_1Y_REPORT.md).
- [Prompt 2A GPU FRONTIER R4](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md) e [auditoria do SCHEDULE](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/AUDITORIA_GPU_SCHEDULE_EXECUTADO.md) — instrução e evidência da fase 2A.
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — planejamento histórico; não descreve o estado executado.
- [REFERENCE_DECISIONS.md](docs/REFERENCE_DECISIONS.md) — procedência e limites do reuso de doadores.

## Variante e ambiente de testes

| Item | Baseline atual |
|---|---|
| Jogo | *Naruto Shippuden: Ultimate Ninja Storm 4 Road to Boruto* — Nintendo Switch |
| Title ID | `01006CF00CF60000` |
| Conteúdo | CNMT da versão base `0`; **update 1.3.0 não integrado** |
| Executáveis originais | Seis módulos NSO e NPDM, autenticados pelo manifesto do projeto |
| Execução | `rtld+0` nas bases guest `0x7000000000` e `0x7100000000`; NCE ARM64 original |
| Apresentação | `android/ns4game` com superfície Vulkan nativa, overlay FPS/VI e input Android; `android/ns4viewer` permanece como visualizador de snapshots para depuração |
| Aparelho de testes | POCO M4 Pro 4G, **8 GB de RAM física**, ARM64 (Mali-G57 MC2), Android 13/API 33 |
| GPU host observada | Vulkan **1.1**; pipelines e readbacks exercitados na Mali-G57 |
| Build Android | NDK r28c (`28.2.13676358`), CMake, API 26+ |
| Fonte do jogo | Arquivos fornecidos localmente pelo desenvolvedor; **não são distribuídos** com o runtime |

O runtime mantém um espaço de endereços guest próprio, loader/linker NSO, relocações, W^X, gerenciamento de memória, registros/contextos NCE, TLS/TLR, threads, SVC e serviços Horizon adaptados. As camadas NVDRV/Maxwell, GMMU/NVMap, VI/BufferQueue e filesystem implementam **somente os contratos necessários e observados até agora**. As equivalências são verificadas por evidência do código original, não por sucesso sintético.

## Progresso comprovado

| Área | Resultado observado | Limite atual |
|---|---|---|
| **NCE e boot** | Inicialização real a partir de `rtld+0`, seis NSOs, relocações, chamadas do SDK, `nnMain`, workers e retomada do guest | Compatibilidade completa do jogo ainda não demonstrada |
| **Kernel e serviços** | Heap guest, mapeamentos/aliases, sincronização, workers e filhos; applet/lifecycle, SM, SSL, FSP, NVDRV, time, ACC e HID | APIs adicionais poderão ser necessárias conforme o guest avançar |
| **Conteúdo** | Leitura RomFS via `fsp-srv` com verificação IVFC, payload original autenticado, parâmetro AM e UID de conta virtual estável | Fonte do jogo depende da infraestrutura local de testes, não de um importador NSP no APK |
| **Maxwell/NVDRV** | Decodificação de GPFIFO/MME, clears, DMA e blits autênticos, fences e journal NVMap; publicação single-pass com execução Vulkan privada, revalidação de bytes e commit transacional | Cobertura geral de shaders e perfis Maxwell incompleta; o draw B197 da 2A ainda não tem perfil de recursos |
| **VI e Android** | Apresentação nativa no `ns4game`, overlay FPS/VI, input de gamepad/tela e snapshots VI verificados no POCO | Menu principal, cena jogável e batalha ainda não alcançados |
| **GPU SCHEDULE (2A)** | 18.546 comparações e 14.826 elisões em testes; 3 recibos de prioridade; `NS4_FAST_CORE_SCOPE` de 8 para 2; 572 aposentadorias elididas; replay privado de 13 draws com speedup 1,22× | Replay privado não é ganho de FPS no guest; a apresentação física segue limitada pelo bloqueio Maxwell |

## Fronteira atual (2A)

A execução física posterior ao GPU SCHEDULE registrou 18 recibos de apresentação do guest e fence `49:3558`, com `boot_return=0`. O FPS medido antes da parada ficou entre 0,997 e 1,331 e caiu a zero. O worker `0x40004` terminou em `WORKER_UNSUPPORTED_HOST_STOP`; a main parou em `pc=7000f28c08`. A tela final não é o menu principal.

O primeiro bloqueio Maxwell é um draw B197 `BEGIN 0x586=4`, `0x35d=0`, `0x35e=6`, `END 0x585=0`, não indexado, alvo `1120x630`, com VS em `0x406170030` (SHA-256 `072162e3…`) e FS em `0x406180030` (SHA-256 `62877615…`). O erro é `MAXWELL_SHADER_PROFILE_MISS`, seguido de `unsupported("par Maxwell sem perfil de recursos implementado")`. `MISSING_WAITER` também aparece em `render_ranges_guard`, sem causalidade comprovada com o miss. [Auditoria 2A](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/AUDITORIA_GPU_SCHEDULE_EXECUTADO.md) · [Baseline 2A](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/BASELINE_2A_20261209.json)

## Evidência visual (1Z)

| Marco | Evidência |
|---|---|
| Seletor de idioma | A original consumido; imagem de carregamento no VI256/49:1210 em [original-scaled-ui](build/intermediate1z/original-scaled-ui/) |
| Bandai Namco | Fade autêntico em [VI375/VI377](build/intermediate1z/original-matrix-ui/visual-live/vi-377/snapshot.png) e [VI566](build/intermediate1z/original-title-atlas-complete/visual-live/vi-566/snapshot.png) |
| CRIWARE | Transição para a segunda abertura em [VI483/49:2330](build/intermediate1z/original-checkpoint-reconnected/visual-live/transition/snapshot.png) |
| CyberConnect2 | Logotipo em [VI565](build/intermediate1z/original-strip-guard-recovered/visual-live/vi-565/snapshot.png) e fade em VI638 |
| Atlas de título R8 | Textura 1024×1024 `R8_UNORM`, swizzle `(0,0,0,R)`, validada em fixture física; boot `original-title-atlas-r8` em andamento no fechamento da 1Z |

## Validação mais recente (1Z/2A)

| Verificação | Resultado |
|---|---|
| CTest host | **29/29 PASS** (revalidado em 09/12/2026) |
| Python | **35/35 PASS** |
| ASan+UBSan focal | **2 PASS / 1 SKIP** por colisão de VA fixa; `SKIP` não é aprovação |
| Preflights do runner | **11/11** nos boots originais que chegaram ao guest |
| Fixture Android | até **962 verificações PASS** |
| Replay privado 2A | 13 draws, referência 900.132,5 µs, candidato 738.188,0 µs, speedup 1,21938, `guest_commit=false` |
| Observação física 2A | 18 recibos de apresentação, fence `49:3558`, `boot_return=0`, menu não alcançado |

Os links de evidência em `build/` e `reports/` apontam para arquivos locais
ignorados pelo Git; eles não existem em um clone público. Nenhum dado original
do jogo, captura bruta, serial ou chave é distribuído com este repositório.

Os `SKIP` do ASan+UBSan são limitações documentadas da instrumentação com VA fixa. Relatórios e recibos completos ficam em `reports/` e `build/`; eles não substituem a verificação do código nem provam menu ou gameplay. [Relatório 1Z](docs/INTERMEDIATE_1Z_REPORT.md) · [Auditoria 2A](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/AUDITORIA_GPU_SCHEDULE_EXECUTADO.md)

## Compilação, execução e relatórios

A partir da raiz do repositório `Project-NS4Android`:

```sh
# Build e testes de host, sem dispositivo/SDK do jogo
cmake -S nce-runtime -B nce-runtime/build/host
cmake --build nce-runtime/build/host -j2
ctest --test-dir nce-runtime/build/host --output-on-failure

# APK de jogo Android (NDK r28c, dispositivo autorizado e entradas privadas)
android/ns4game/build.sh --install
```

Os testes históricos da API e do loader (Fase 11A) continuam disponíveis:

```sh
python3 nce-runtime/tools/run_host_tests.py
python3 nce-runtime/tools/run_legacy_test10.py
python3 nce-runtime/tools/run_integrated_test10.py
python3 nce-runtime/tools/verify_phase11a_integrity.py
```

Esses comandos da 11A **não constituem, por si só, a validação atual**. Para reproduzir a matriz de boots originais, consultar os procedimentos e as evidências do [relatório 1Z](docs/INTERMEDIATE_1Z_REPORT.md), os runners mantidos em `tools/` e `reports/`. O runner de boot original e as ferramentas de fixture exigem as entradas locais autenticadas, Android NDK/ADB e dispositivo ARM64 autorizado. A matriz exige dois boots `rtld+0` foreground em bases distintas e o controle sem ativação, preservando o mesmo hash de binário. Não se deve atribuir sucesso a retries ou testes parciais sem verificar os registros.

**Privacidade e distribuição:** NSOs, NPDM, NCA/NSP, chaves, dados privados do jogo e relatórios contendo payloads sensíveis não devem ser publicados. O runtime não distribui o SDK nem os arquivos do jogo. O `ns4game` é um aplicativo de desenvolvimento, não um APK independente que solicita NSP ao usuário.

## Linha do tempo técnica (resumo)

- **11A–11I:** API NCE controlada, loader, seis NSOs e caminho original `main → SDK`. [Relatório consolidado](docs/1.%20FASE%20INICIAL%20-%2011A-11I_REPORT.md)
- **11J–11Z:** linking/inicialização, serviços Horizon, lifecycle, threads, execução original dos workers, heap, `nnMain`, NVDRV e primeiras operações Maxwell CPU. [Relatório consolidado](docs/2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md)
- **11AA–1N:** clears/DMA Maxwell CPU, filas VI, múltiplos workers com filhos, RomFS autenticado, tempo compartilhado e continuação do caminho de exibição/serviços. [Relatório consolidado](docs/3.%20FASE%20INTERMEDI%C3%81RIA%20-%2011AA-INTERMEDIARIA_1N_v3_REPORT.md)
- **1O–1Y:** NVDRV/GMMU/NVMap, GPFIFO/MME, submissão e commits Maxwell, shaders de UI, Atlas2, BC1/BC3, MRT, blits por setor e continuidade até o seletor de idioma. [Relatório consolidado](docs/4.%20FASE%20INTERMEDI%C3%81RIA%20-%20INTERMEDIARIA_1O-INTERMEDIARIA_1Y_REPORT.md)
- **1Z:** publicação single-pass, seleção de idioma, aberturas Bandai Namco/CRIWARE/CyberConnect2, lote de UI de 81.740 words e suporte ao atlas R8. [Relatório 1Z](docs/INTERMEDIATE_1Z_REPORT.md)
- **2A (última executada):** GPU SCHEDULE, apresentação nativa no `ns4game`, replay privado de 13 draws e bloqueio B197 sem perfil de recursos. [Auditoria 2A](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/AUDITORIA_GPU_SCHEDULE_EXECUTADO.md)

## Próxima etapa — concluir a 2A

O recorte prioritário é implementar o perfil de recursos Maxwell do draw B197 observado na 2A, usando o recibo físico (VS/FS, CBUFs, TIC/TSC, alvos e hashes) e o mesmo contrato transacional do single-pass. Em paralelo, preservar a apresentação Vulkan nativa do `ns4game`, o overlay FPS/VI e o caminho de input já existente. O gate da fase continua sendo o **menu principal original visível e navegável por input real no POCO**; boot, snapshot, fence ou tela preta não provam esse resultado. O [prompt R4](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md) registra o estado e as entregas que devem ser preservadas.

A implementação deve respeitar os layouts e as fences originais, inclusive buffers de cor inicialmente carregados; não deve fabricar pixels, respostas IPC nem incrementos de fence para fazer a fase parecer concluída.

## Referências e licenças

O projeto reutiliza/adapta, mediante verificação de origem e licença, componentes de [P5R-Android](https://github.com/Brandon04Gonzalez/p5r-android), [P4G-Android](https://github.com/nxdevxz/p4g-android), [switch2pc](https://github.com/ctj01/switch2pc), libnx e tradutor Ryubing/Ryujinx. NVN e NVDRV/GPFIFO **não** têm APIs intercambiáveis; o aproveitamento de Vulkan dos ports Persona requer adaptação ao modelo transacional do NStorm4. Consulte [decisões de referência](docs/REFERENCE_DECISIONS.md), [aviso de terceiros](THIRD_PARTY_NOTICES.md) e `third_party/notices/`.

Os resultados e artefatos de testes são locais, organizados sob `reports/`/`build/`, e não substituem o código-fonte nem os arquivos licenciados do jogo.
