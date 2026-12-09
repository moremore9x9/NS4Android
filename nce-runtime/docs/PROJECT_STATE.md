# Estado do Project-NS4Android NCE

> **Documentos consolidados:** os relatórios individuais por fase foram reunidos nos quatro volumes numerados em `docs/`. Os links históricos deste arquivo apontam para o volume que contém a fase correspondente.

## Estado atual da fase 2A

O GPU SCHEDULE foi aplicado e medido em replay privado: 18.546 comparações, 14.826 elisões, três recibos de prioridade, `NS4_FAST_CORE_SCOPE` de 8 para 2, 572 aposentadorias elididas e speedup de 1,22× em 13 draws. A observação física registrou 18 recibos de apresentação do guest e fence `49:3558`, com `boot_return=0`; o FPS antes da parada ficou entre 0,997 e 1,331 e caiu a zero. O worker `0x40004` terminou em `WORKER_UNSUPPORTED_HOST_STOP` e a main parou em `pc=7000f28c08`.

O bloqueio Maxwell é um draw B197 não indexado, alvo `1120x630`, VS `0x406170030` e FS `0x406180030`, recusado por `MAXWELL_SHADER_PROFILE_MISS`. O menu principal não foi alcançado. [Auditoria 2A](../../NS4Android_2A_DEEPSEEK_FRONTIER_R4/AUDITORIA_GPU_SCHEDULE_EXECUTADO.md) · [Baseline 2A](../../NS4Android_2A_DEEPSEEK_FRONTIER_R4/BASELINE_2A_20261209.json) · [Prompt R4](../../NS4Android_2A_DEEPSEEK_FRONTIER_R4/PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md)

## Estado atual da continuidade 1Z

O `KickoffPb` original publica lotes pelo single-pass no POCO, com execução Vulkan privada seguida de revalidação dos bytes e commit transacional. O jogo consumiu A no seletor de idioma e exibiu Bandai Namco, CRIWARE e CyberConnect2. O boot `original-title-atlas-complete` avançou até VI671. O lote de interface de 81.740 words reconheceu os shaders e recusou o atlas R8 do primeiro draw novo. O suporte ao atlas foi validado com fixtures físicas e está em nova execução original. Aviso de autosave, título, menu principal e batalha seguem pendentes. [Abertura em VI566](../build/intermediate1z/original-title-atlas-complete/visual-live/vi-566/snapshot.png) · [Relatório 1Z](INTERMEDIATE_1Z_REPORT.md) · [Checkpoint](NS4ANDROID_HANDOFF.md)

## Estado atual da continuidade 1Y

O original `01006CF00CF60000`, CNMT 0, executou o Atlas2 na Mali e consumiu a seleção de idioma. No POCO, publicou os mips estreitos em 50:23, a cópia integral de 128 KiB em 50:40 e a de 4 MiB em 50:46, com hashes coincidentes com os replays. O limite por orçamento do journal permitiu também os lotes originais seguintes até 50:51. O Viewer apresentou novos frames de carregamento. Título, menu e batalha seguem pendentes. [Continuidade](NS4ANDROID_HANDOFF.md)

## Baseline histórico da fase 11W

**PARTIAL para o primeiro frame.** Os dois boots originais no POCO consumiram o segundo KickoffPb com 24 escritas GR virtuais e fence `(48,4)`. O terceiro lote também aposentou no modelo CPU, em `(48,6)`. O SDK consumiu o `MapMemory` de 64 KiB do heap com os workers quiescentes e iniciou um terceiro worker. Ambas as bases chegaram a **12.025 eventos SDK**. O controle ficou na espera `0x30008` antes do heap.

A fronteira é `fsp-srv::OpenDataStorageByCurrentProcess` (CMIF 200, handle `0x30013`, objeto 1), em `SDK+0x389954` com LR `SDK+0x367684`. A próxima dependência é um `IStorage` respaldado pelo RomFS autenticado. GPU Mali, VI e frame seguem sem observação. [Relatório 11W](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo](../reports/phase11w/summary.json) · [Matriz Android](../reports/phase11w/accepted-final/summary.json).

## Baseline histórico da fase 11V

**A parcial, B bloqueado, C não alcançado.** O executor modela o estado GR do bit 3 de `0x419F78`, corroborado pelo NVK e exercitado em fixture. No POCO, o segundo `KickoffPb` autentica o mesmo fluxo de 12.330 words e agora alcança a leitura MME `0x578` de `0xD00`. O alvo anterior, `0x418800` com máscara `1`, ainda depende de semântica GM20B demonstrável. O lote segue pendente, sem reply e com fence `(48,2)`.

Os dois boots originais chegaram aos mesmos 6.963 eventos SDK da 11U. O controle ficou em `0x30008` antes do heap. Chamada NVN compatível, GPU Mali, VI e frame seguem sem demonstração. [Relatório 11V](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo](../reports/phase11v/summary.json) · [Matriz Android](../reports/phase11v/accepted-final/summary.json).

## Baseline histórico da fase 11U

**U1 parcial, U2 bloqueado, U3 não alcançado.** Os boots no POCO, nas duas bases, autenticaram o segundo lote original de 12.330 words. O parser completo confirma o pacote inline que atravessa as entradas 3 e 4. A macro MME 39 espera o valor 1 no scratch B197 `0xD00` após emitir `SET_FALCON04` para o alvo GR `0x418800`. A semântica de escrita mascarada e a produção do status no contexto GM20B continuam pendentes. O segundo lote permanece sem commit e sem resposta, com fence `(48,2)` do primeiro lote.

O runtime ganhou bindings de constant buffer por estágio e slot e validação de estado ZCull, exercitados em fixture. Os boots em primeiro plano ficaram em 6.963 eventos SDK por base. Chamada NVN compatível, trabalho no Mali, apresentação VI e frame seguem sem demonstração. [Relatório 11U](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo](../reports/phase11u/summary.json) · [Matriz Android](../reports/phase11u/accepted-final/summary.json).

## Baseline histórico da fase 11T

**O1 PASS, O2 PASS, O3 PARTIAL.** Nas duas bases, o boot original de `rtld+0` executou o primeiro lote Maxwell de 560 words pelo modelo síncrono de CPU. Cinco releases e quatro reports atingiram o heap canônico. O SDK consumiu o fence `(48,2)` e enviou um segundo lote, chegando a 6.963 eventos SDK da principal por base. O controle sem ativação permaneceu em `0x30008` antes do heap.

O segundo KickoffPb está pendente em `SDK+0x389954`, LR `SDK+0x367684`. A macro MME 39 emite `SET_FALCON04` B197 (`0x8C4`) para o registrador GR `0x418800`, com valor e máscara 1. A próxima dependência é implementar essa operação de firmware e sua confirmação na mailbox antes de concluir o lote. Chamada NVN compatível, trabalho no Mali, apresentação VI e frame seguem sem demonstração.

[Relatório 11T](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo](../reports/phase11t/summary.json) · [Matriz Android](../reports/phase11t/accepted-final/summary.json).

## Baseline histórico da fase 11S

**A e B PASS. C PARTIAL. D NOT_REACHED.** Dois boots originais de `rtld+0` no POCO atingiram 6.861 eventos SDK por base. O SDK consumiu a alocação de 4.096 entradas GPFIFO no fd 5 e o fence inicial `(48, 0)`. Continuou por `AllocObjCtx`, `SetTimeout`, `SetUserData` e `ZCullBind`. O controle ficou em `0x30008` antes do heap.

A fronteira é a primeira submissão original `KickoffPb` (`0xC018481B`, Ioctl2 cmd 11, clone `0x3000E`, fd 5), PC `SDK+0x389954`, LR `SDK+0x367684`. O segmento de 560 words na VA GPU `0x400010000` resolve para NVMap 2 no heap `0x40008B0000`. A primeira operação de classe sem executor é `SET_ANTI_ALIAS_ENABLE`, classe Maxwell `0xB197`, subcanal 0, método `0x54D`. O ioctl ficou sem resposta e o syncpoint permaneceu em zero. A próxima etapa é executar o lote de inicialização com efeitos Maxwell, escrita no backing e ordenação de semáforos verificáveis. NVN compatível, execução GPU, VI e frame seguem sem demonstração.

[Relatório 11S](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11s/summary.json).

## Baseline histórico da fase 11R

**Gates A, B e C PASS. Gate D BLOCKED.** Em dois boots originais Android de `rtld+0`, nas bases `0x7000000000` e `0x7100000000`, a thread principal consumiu o retorno de SVC03 e continuou de `SDK+0x367640` para NVMap Param, MapBufferEx e o canal `/dev/nvhost-gpu`. O atributo Horizon Uncached é modelado para CPU sobre o heap Android cacheável. As oito associações VA conservam o backing NVMap existente. O canal fd 5 ficou vinculado ao espaço VA fd 2 e ao NVMap fd 4. A TransferMemory retida segue protegida. O controle sem ativação repetiu a espera em `0x30008` antes do heap, e os dois workers mantiveram suas esperas originais nos boots em primeiro plano.

A fronteira é `AllocGpfifoEx2` (`0xC020481A`), sessão `0x3000D`, fd 5, em `SDK+0x389954` com LR `SDK+0x367684`, sem resposta. O próximo passo é integrar uma fila de canal e um syncpoint com vida útil, visibilidade de dados e conclusão verificáveis. Não há evidência de submissão, chamada NVN autenticada ou apresentação.

[Relatório 11R](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11r/summary.json).

## Baseline histórico da fase 11Q

**Gates A, B e C PASS. Gate D PARTIAL_BLOCKED.** Os boots Android de `rtld+0` nas bases `0x7000000000` e `0x7100000000` consumiram o Open original de `/dev/nvhost-ctrl-gpu` na raiz NVDRV `0x3000D` (fd 1, SVC/SFCO/NvError 0). A thread principal avançou pelo Ioctl3 de características GM20B, consultas TPC/ZCULL, evento insinalizado e operações de `nvhost-as-gpu`, `nvhost-ctrl` e `nvmap`. Cada boot teve 5.617 eventos SDK da principal. O controle sem ativação repetiu a espera em `0x30008` antes do heap. A TransferMemory de 8 MiB permanece protegida, e os dois workers mantiveram as esperas originais no evento de erro de GPU e na condição, respectivamente.

A primeira dependência pendente é `SetMemoryAttribute`, SVC03 em `SDK+0x3897FC`, LR `SDK+0x3398B0`, para aplicar `Uncached` à faixa de 64 KiB do heap `0x40008A0000` já registrada no NVMap. O próximo passo é prover backing com política de cache e visibilidade CPU/dispositivo para essa faixa e verificar o consumo pela instrução original. NVN, submissão, FS e apresentação de frame seguem sem observação.

[Relatório 11Q](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11q/summary.json).

## Baseline histórico da fase 11P

**Gates A, B e C PASS. Gate D PARTIAL_BLOCKED.** Dois boots originais Android a partir de `rtld+0` consumiram `nvdrv::Initialize`, fecharam o handle guest `0x50001` e preservaram uma referência de serviço à TransferMemory de 8 MiB em `PROT_NONE`. O guest consumiu também `CloneCurrentObjectEx(1)`, `SetAruidByPID(1)` e `FinishInitialize(1)`. O controle sem ativação permanece antes do heap, em espera por `0x30008`.

A fronteira após `nnMain` é `nvdrv::Open("/dev/nvhost-ctrl-gpu")`, cmd0 em SVC21 `SDK+0x389954`, LR `SDK+0x367684`. O próximo passo é integrar os recursos e eventos do dispositivo de controle a um backend compatível, com fd vinculado à sessão. O pedido ficou sem resposta. NVN e apresentação seguem sem observação.

[Relatório 11P](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11p/summary.json).

## Baseline histórico da fase 11O

**Gates A, B e C PASS. Gate D PARTIAL_BLOCKED.** Dois boots originais Android consumiram o move handle `ssl`, os controles de ponteiros, domínio e clone, e `SetInterfaceVersion(3)`. A principal alcançou `nnMain` em `main+0x931C10` e executou o `BL` em `main+0x931CBC`, confirmado pelo LR salvo e pelo frame chamador do SDK. Os dois workers continuaram com suas esperas distintas. O controle sem ativação permaneceu antes do heap em `0x30008`.

A principal consumiu `CreateTransferMemory` e a aquisição `nvdrv`. A fronteira é `nvdrv::Initialize` cmd3 em SVC21 `SDK+0x389954`, LR `SDK+0x367684`, com dois copy handles e transferência de 8 MiB. O próximo passo é integrar a retenção e a visão autorizada da memória ao driver. Não houve resposta cmd3. FS, chamada NVN autenticada e apresentação seguem sem observação.

[Relatório 11O](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11o/summary.json).

## Baseline histórico da fase 11N

**Gates A, B e C PASS. Gate D PARTIAL_BLOCKED.** Nos dois boots Android a partir de `rtld+0`, a principal consumiu o SVC04 original de 16 KiB para `main+0x35AE000` (CodeData/CanAlias, origem PROT_NONE, destino Stack/RW) e avançou para `QueryMemory` em `SDK+0x389818`. O inicializador de `main` iniciou o segundo worker original e avançou após SVC1C pela sinalização da condição por esse worker. O worker de GPU continuou sem sinal no evento `0x30007`. O controle sem ativação permaneceu antes do heap no evento `0x30008`.

A nova fronteira é `sm::GetService("ssl")`, SVC21 PC `SDK+0x389954`, LR `SDK+0x367684`, sessão `0x30001`, CMIF cmd 1. O próximo passo é integrar a sessão SSL tipada e o primeiro comando real do SDK ao dispatcher existente, com suporte TLS e verificação de certificados quando requeridos. `nnMain`, FS, NVN e frame seguem sem observação. O heap chega a 2.051.014.656 bytes de RSS até o checkpoint original de TLS.

[Relatório 11N](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11n/summary.json).

## Baseline histórico da fase 11M

**Gates A, B e C PASS.** Dois boots Android de `rtld+0` consumiram o retorno de `SetHeapSize(0x7A400000)`, inicializaram TLS no heap e executaram inicializadores originais de `subsdk2` e `main`. O heap é RW, usa backing anônimo, tem base modelada `0x4000000000` e elevou o `UsedNonSystem` para `0x7FDA1000`. O controle sem ativação parou antes do heap. O worker permaneceu estacionado no evento de GPU `0x30007`.

A principal parou com SVC04 `MapMemory` pendente em `SDK+0x389804`, LR `SDK+0x338650`, origem `main+0x35AE000`, tamanho `0x4000`. O próximo passo é estender o alias para CodeData de módulos autenticados, com rollback de faixa e exclusão comprovada com o worker presente. `nnMain`, NVN e frame continuam sem observação.

[Relatório 11M](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e matriz](../reports/phase11m/summary.json).

## Baseline histórico da fase 11L

**Gates A e B PASS. Gate C PARTIAL.** Nos dois boots Android a partir de `rtld+0`, o perfil de primeiro plano modelado publicou uma única mensagem de foco. A principal consumiu `ReceiveMessage(15)`, consultou `InFocus`, retornou de `nninitInitializeSdkModule` e entrou em `nninitStartup` em `main+0xF28EF0`. O perfil sem ativação reproduziu a espera pendente no evento `0x30008`. O worker permaneceu aguardando `0x30007`, sem sinal e sem retorno guest.

A fronteira é `SetHeapSize(0x7A400000)`, SVC 1 em `SDK+0x3897E0`, LR `SDK+0x3396A8`, sem resultado. O próximo marco é mapear e contabilizar de forma transacional o heap do processo e verificar o retorno pelo wrapper original. Inicializadores da aplicação, `nnMain` e frames seguem sem observação.

[Relatório 11L](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [Resumo e validação](../reports/phase11l/summary.json).

## Baseline histórico da fase 11K

**Gates A e B PASS. Gate C e resultado funcional PARTIAL.** A variante, o perfil de lançamento e o prefixo original 11I/11J foram preservados. Dois boots Android a partir de `rtld+0`, nas bases `0x7000000000` e `0x7100000000`, consumiram o StartThread original em `SDK+0x38984C` com handle `0x40001`. O worker executou a partir de `SDK+0x338930` com Context próprio, LR zero e TLR `0x08020400`. Os dois executores usaram Blocks diferentes e o mesmo espaço guest. A página de origem do alias ficou protegida e a pilha do worker usou o destino canônico.

O worker aguardava o evento de erro de GPU `0x30007`, sem sinal, em SVC 0x18 `SDK+0x389900`, LR `SDK+0x338464`. A principal avançou até o mesmo wrapper, com LR `SDK+0x339498`, para aguardar indefinidamente o evento de mensagens `0x30008`. O lançamento atual não fornece um produtor para esse evento. A execução principal parou sem resposta e o worker foi retirado da espera no host e coletado com join. `nninitInitializeSdkModule` não retornou. `nninitStartup`, inicializadores, `nnMain` e apresentação de frame continuam não observados.

O próximo marco é fornecer uma origem de mensagens de lifecycle e verificar sua recepção pelo SDK. A fase 11K integra código dos donors ao executor e ao launcher. O [relatório 11K](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md), o [resumo](../reports/phase11k/summary.json) e a [matriz de adoção](../reports/phase11k/donor_adaptation.md) registram a validação e as limitações.

## Baseline histórico da fase 11J

Atualizado pela **fase11J — funcional PARTIAL**. Base01006CF00CF60000/CNMT0; update1.3.0 excluído; SDK SHA256 `8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1`.

- **Fluxo original:** rtld+0 → seis módulos/lista/lazy linking → Start → nnosInitialize retornou → callback → nninitInitializeSdkModule → SM/lm → applet/domain/interfaces/ARUID/eventos → MapAliasStack retornou → CreateThread/GetThreadId/SetThreadCoreMask consumidos → **StartThread09 pendente**.
- **Gates11J:** A PASS_AUTHENTIC_INITIALIZED_WORKER_THREAD; B BLOCKED_PER_THREAD_NCE_EXECUTION; C PARTIAL_ORIGINAL_NNINIT_SDK_MODULE. Nenhuma instrução do worker executou, nenhum sucesso de StartThread fornecido. nninitInitializeSdkModule não retornou; nninitStartup/INIT_ARRAY da aplicação/nnMain/rendering não alcançados.
- **Fronteira:** SDK38984C, SVC09, X0=40001, LR3389C4, último BL3389C0. Registry contém worker **Initialized**: handle40001/ID64 modelado100000000/owner e geração do processo. Original STRW389840 → output, STRW338850 → ThreadTypeSDKCCA000+1B0, STRX338868 → ID+1B8. SetCore0F core2/mask4 foi consumido antes do start. RegisterSystemWorkerHandler/SetupGpuErrorHandler ainda ativos.
- **Context/TLR:** entrySDK338930/X0SDKCCA000/SPalias+FE0; Context próprio, GPR/LR/TPIDR/NZCV/SIMD zero salvo X18 odd MODELED_CREATION_CFI_SEED; somente FPCR/FPSR clonados do caller. TPIDRRO08020400, slot512 próprio em página já possuída; slots0/1 preservados. Perfil MODELED_LEGACY_ZERO_KERNEL_TLR deixa110/1F0/1F8 zero. Pin Mesosphere define110, mas firmware do jogo não provada; não se copiou mainTLS nem donor16KiB.
- **Ownership:** até6 workers+main, MODELED_THREAD_COUNT_LIMIT; namespace thread40001..4FFFF separado de main20001 e sessões30001...; ID64 distinto de handle/PID/ARUID/TID. Publicação transacional/rollback, objetos não copiáveis e close de Initialized com referência externa testados. Leases TLR/alias sobrevivem ao handle até último uso; teardown não libera mapping vivo.
- **Alias11I preservado:** sourceSDK+CCB000 hostPROT_NONE/CodeData/Locked; destinoStack/RW canônico, src/dst página1000, ptrSDK334450 em dest+FE0 intacto. MODELED_EXCLUSIVE_ACCESS_EQUIVALENT, não PFN compartilhado; thread_users bloqueia unmap/clear. Nenhum acesso concorrente foi admitido; reavaliar contrato antes de start.
- **Próximo marco único:** execução NCE própria para StartThread observado, com prova isolada de dois contextos e park/teardown seguro. Engine atual Block/context/handler único, ns4_active_tp global, entry stub/pool mutável e routing de serviços main-only impedem start seguro. Engine/assembly/Context/fault não foram alterados; não basta thread_local ou pthread detached. Nenhum teste NCE de dois contextos foi executado nesta fase.
- **Estado preservado:** PID4096, main20001/IDfixture1122334455667788, mainTLR08020200/ThreadPointer08022200; guestmainX18=0 original e hostTLS/X18/FP restaurados. ARUID1/globalSDKC46300, SM30001/ILogger30003/apm30004/appletOE30005/root1/filhos2..10; lm30002 fechada; eventos30006/30007 não sinalizados. Sem novos waiters; MODELED_EMPTY_WAIT_SET_SIGNAL segue restrito ao prefixo real sem waiters.
- **Recursos/limites:** mesmo shared-default application profile, NPDM32MiB não encaminhados; GetInfo10=0/15=2GiB/16=93.982.720. Sem cobrança extra por slotsTLR já possuídos/alias host. Counter19.2MHz/CoreMask7; corevirtual2 não é afinidade Android. Arena64KiB não é stack NPDM10MiB; ThreadPointer producer e bytes Nintendo rtld+4000 continuam desconhecidos; sparse-BSS zero fast-path modelado preservado.
- **Validação final:** CTest13/13;60 checks criação host/Android; alias59. UBSan13/13; ASan/UBSan11PASS+2SKIP por VA fixo errno17. Dois boots RTLD accepted-v2, bases7000000000/7100000000, mesmo binário48a84c3a…fe794d;341 eventosSDK/limite512. Unicorn seletivo wrapper/STR/CBZ e erro sintético com store incondicional, zero scratch hazards; sem claim de scheduler/equivalência global. Regressão11I e integridade finais registradas.

[Resumo11J](../reports/phase11j/summary.json) · [matriz final](../reports/phase11j/accepted-v2/summary.json) · [relatório](2.%20FASE%20INICIAL%20-%2011J-11Z_REPORT.md) · [autenticação](../reports/phase11j/authentication.json) · [auditoria NCE](../reports/phase11j/execution-audit.json) · [baseline11I](../reports/phase11i/summary.json).

Somente fase11J; sem commits/push ou início de11K.
