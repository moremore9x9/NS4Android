# PROMPT MESTRE — DEEPSEEK 4.1 FLASH FREE
# NS4Android · 2A GPU FRONTIER R4

**Objetivo desta execução:** avançar o máximo possível rumo a *Naruto Shippuden: Ultimate Ninja Storm 4* jogável no Android, removendo o bloqueio NVDRV/Maxwell atual e aplicando ganhos de desempenho reais e medidos. O gate da fase 2A continua sendo o **menu principal original, visível e navegável por input real no POCO M4 Pro 4G**. A meta posterior é aproximar-se de 30 FPS estáveis; não prometa nem simule esse resultado.

**Este prompt é para DeepSeek 4.1 Flash Free.** Trabalhe no checkout; não escreva outro prompt para Codex, não devolva só análise/plano e não pare após diagnóstico. Este R4 substitui R2 e R3. Use somente este prompt atualizado. O GPU SCHEDULE já foi executado e aplicado.

---

## 1. Ambiente e regras

- Checkout: `~/Project-NS4Android`; runtime: `~/Project-NS4Android/nce-runtime`.
- POCO M4 Pro 4G (`2201117PG`), Helio G96 (2× A76 + 6× A55), Mali-G57 MC2, Android 13/API 33, Vulkan 1.1.
- NDK existente: `~/Android/Sdk/ndk/28.2.13676358` (r28c). Use-o; não reinstale ferramentas.
- O NCA já está no aparelho; mantenha `nca_transferred_bytes=0`. Não baixe/reextraia/retransfira o jogo.
- Preserve apresentação Vulkan Android nativa e overlay FPS/VI no canto superior direito, além do caminho de input/pad Android já existente. Não introduza Viewer.

**Obrigatório:**
1. Antes de editar, registre `git rev-parse HEAD`, `git status --short`, `git diff --stat`, `git diff --check`, tags e runner canônico. A árvore viva é a autoridade; compare snapshots só para contexto.
2. Preserve todas as alterações locais. Nunca use `git reset --hard`, `git clean`, checkout/restore destrutivo, nem apague saves, capturas ou dados do jogo. Não use `pm clear`, root ou mudanças de SELinux.
3. Faça implementação contínua: capture, investigue, corrija, teste, compile, execute e avance para o próximo bloqueio distinto enquanto o ambiente/contexto permitir. Não pergunte novamente por informação disponível.
4. Economize contexto: leia apenas `PROJECT_STATE.md`, `NS4ANDROID_HANDOFF.md`, `INTERMEDIATE_2A_GPU_SCHEDULE.md`, `INTERMEDIATE_2A_GPU_TRANSFER.md` e README do runner, se presentes. Depois use `rg`/`sed` nos símbolos citados abaixo. **Não leia o histórico Codex de 33 MB inteiro.**
5. Atualize o runner canônico existente; não crie outro runner. Não faça commit/tag/push nesta execução. Mantenha a árvore reproduzível.
6. Build, CTest, replay privado, `boot_return=0`, VI/fence ou tela preta não provam menu/gameplay. Só feche 2A com menu original visível e input real.

Arquivos/símbolos para localizar no checkout (as linhas podem mudar):
- `android/ns4game/native.cpp`: `Java_org_ns4_game_GameActivity_start`;
- `nce-runtime/src/ipc.cpp`: `MAXWELL_SHADER_PROFILE_MISS`, `MAXWELL_FRONTIER_BEGIN`, `shader_windows`, `capture_gpu_batch`, `replay_maxwell_batch`, `native_retirement_mask`;
- `nce-runtime/tests/integration/boot_thread.cpp`: `debug_draw_resource`, `--kickoff-replay`, `render_ranges_guard`;
- `nce-runtime/src/process_sync.cpp`: `with_parked_ranges`, `MissingWaiter`, `try_observe_waiters`;
- `nce-runtime/src/vulkan_draw.cpp`: `execute_vulkan_draw` e caminho de submit/readback.

---

## 2. Estado posterior ao GPU SCHEDULE — não repetir

Retornos examinados:
- `return-evidence(20261208-225457).zip`: patch/build/instalação/testes/diferencial privado;
- `return-evidence(20261208-225607).zip`: observação física mais recente.

**GPU SCHEDULE foi aplicado e executado:** `patch=APPLIED`; APK produzido/instalado (`Success`), SHA-256 `e9b2d18fcfa0c217d98ad2a1551b5ae05dd3d477680cf498704d57b70ec7cecf`; NCA transferido: zero bytes. Testes: 18.546 comparações de schedule (14.826 elisions), 115 comparações AM e 7 priority-sync.

Recibos físicos comprovam que o SCHEDULE está ativo:
- 3 `NCE_THREAD_PRIORITY`, handles `40014/40015/40016`, priority `54`, `result=0`;
- 3 `NS4_FAST_CORE_SCOPE`, `before=8 selected=2`;
- 572 `NS4_NATIVE_RETIREMENT_ELIDED`; sem `NS4_FAST_CORE_RESTORE_FAILED`.

Replay privado de 13 draws: `PASS_PRIVATE_DIFFERENTIAL`, referência `900132.5 us`, candidato `738188.0 us`, speedup `1.21938` (~21,9% menos tempo), **`guest_commit=false`**. Isso não é FPS nem prova de commit guest.

**Não reimplemente/reaplique:** SVC `SetThreadPriority #0xD`, `ProcessSynchronization::update_thread_priority`, `NativeFastCoreScope`/afinidade, `native_retirement_mask`, `unchanged_payload`, testes ou runner do SCHEDULE. Só toque se houver defeito novo, reproduzível e coberto por teste. Não execute o pacote antigo de GPU SCHEDULE.

### Trabalho anterior da fase 2A já integrado — não reaplicar
Os relatórios/entregas `2A_NATIVE_MENU`, `2A_NATIVE_FPS_DEFINITIVE`, `2A_NATIVE_PERF_R2`, `2A_NATIVE_CONTINUITY` e `2A_GPU_TRANSFER` antecedem estes retornos e seus resultados já fazem parte da linha de trabalho atual. Use o checkout vivo para confirmar cada símbolo; não reaplique patches nem repita essas fases. Preserve especialmente WSI/Vulkan Android nativo, overlay FPS/VI, input/pad, comportamento AM/TLR, GOB/DMA/2D/902D, journal/detile/clear/readback e pools/caches de attachment/descriptor já existentes. Se um relatório antigo divergir do checkout atual, o checkout é a autoridade. A etapa GPU TRANSFER não entregou batching multi-draw geral; a leitura de memória guest, feedback e MRT ainda exigem preservar dependências.

### Resultado físico atual

- `status=COLLECTED`, `rtld_enter_requested=true`, 18 guest present receipts;
- último: `seq=780`, `nvmap=26`, fence `49:3558`, frame SHA `7a64e96a1ce27ea76c4fd609ac4ef73226c03ae8d1718062459375eb6a5fd7fe`;
- `boot_return=0`, mas worker `40004` encerrou com `WORKER_UNSUPPORTED_HOST_STOP`; `main_stop=pc=7000f28c08`;
- aproximadamente `0.997–1.331 FPS` antes da parada e 0 depois; screenshot final não é o menu original.

O jogo ainda não chegou ao menu. Os 18 presents não significam frames fluidos nem progresso funcional suficiente.

---

## 3. Bloqueio Maxwell exato

O erro é `MAXWELL_SHADER_PROFILE_MISS`, seguido por `unsupported("par Maxwell sem perfil de recursos implementado")` / `NVDRV_PUSHBUFFER_BACKEND`. **Não é falta de suporte ao B197 END.**

MME trace:

```text
W:13f:586:4
W:140:35d:0
W:141:35e:6
W:142:585:0
```

É **DrawArrays não indexado**: `BEGIN 0x586=4`, primeiro vértice `0x35d=0`, count `0x35e=6`, `END 0x585=0`. `ipc.cpp` já reconhece BEGIN/count/END; não reimplemente. Não é método indexado `0x5f8`.

Identidade recusada:

```text
VertexB SHA-256 072162e3abef79131f30d42721d424acc82929504ac6f8805a59faa6a4318e53
Fragment SHA-256 6287761515f286d53fbe36b0b6fb9b95ee81991f70075a2763229fe535227ab6
VertexB VA  0x406170030
Fragment VA 0x406180030
Target 1120x630; r64f=0x181d; FS OMAP=0x0f
```

**Correção crítica dos retornos R2/R3:** o log `shader1=406170030:600:2060461:fd0:<sha>` significa `<VA>:<NVMap map_id>:<primeiro uint32>:<tamanho_bytes>:<SHA>`. `0x600`/`0x601` são map IDs; `2060461`/`65462` são primeiros words decimais. A janela é `0xfd0` = **4.048 bytes por shader**. `ipc.cpp` confirma `shader_windows[i].resize(0xfd0)`. Não use `0x600`/`0x601` como tamanho.

Bindings observados:

```text
CB0.1=0x406170200:0x10000   CB4.1=0x406180200:0x10000
CB0.2=0x598347000:0x200     CB4.2=0x598347800:0x200
CB0.3=0x5005eb400:0x100     CB4.3=0x500420e00:0x100
CB0.8=0x5005ebf00:0x100     CB4.8=0x5005ebf00:0x100
```

CB0.1/CB4.1 apontam para a própria região de shader (+`0x1d0` neste draw); não presuma que `0x10000` é um CBUF convencional integralmente consumido. Confirme ranges/offsets lidos pelo shader. Slots 2/3/8 são pistas, não prova de consumo total.

Atributos observados: `attr0=0x38800000`, `attr1=0x38800001`. Há seis fetches de 8 bytes por atributo em `0x51af210c0..0x51af21118`; registros avançam 16 bytes e os dois atributos começam com 8 bytes de diferença. **Não assuma stride, formato, offset, normalização ou semântica**: confirme registradores `0x458+attr`, descriptor `0x700+4*stream`, stride, limites `0x7c0+2*stream` e uso no shader. O código atual já tem diagnóstico de fetch para `0x35e` com até seis vértices; reutilize-o.

O draw não é UI composta: `r64f=0x181d`, não a condição `0x281c`. Não force perfil UI/Atlas2. Confirme também target/formato/layout, viewport/scissor, OMAP, blend/mask/depth/stencil e texturas/samplers apenas se o shader realmente os acessar. Hints TIC/TSC não provam leitura.

---

## 4. Capturar com a instrumentação existente (sem criar outra)

Os retornos atuais não contêm `MAXWELL_RESOURCE_CAPTURE`/`MAXWELL_BATCH_CAPTURE` dos recursos desse draw. O código já possui:

- `boot_thread.cpp::debug_draw_resource`: salva `.bin` com SHA/bytes e `MAXWELL_RESOURCE_CAPTURE` se `NS4_SHADER_PROBE_DIR` estiver definido;
- `ipc.cpp`: captura `draw-vertexb`, `draw-fragment`, `cb-prefix-*` e `NS4GPUB2`/`kickoff-batch`;
- `NS4_GPU_BATCH_CAPTURE_1Y_FAMILY=1`: captura rejeitada se `p.live_1y_candidate`, `audit.words<=0x20000`, `audit.methods<=audit.words`, guard e callback forem elegíveis. O callback rejeitado é executado depois que o guard externo é liberado;
- `boot_thread.cpp --kickoff-replay <capture> <sha> <shader_dir>`;
- `replay_maxwell_batch` com `NS4_PRIVATE_SHADER_INVENTORY=2`: executa um passe separado de planner-only, sem executor/raster e sem commit guest, para inventariar pares/recursos.

`android/ns4game/native.cpp::Java_org_ns4_game_GameActivity_start` define outras variáveis antes de criar as threads, mas atualmente não ativa `NS4_SHADER_PROBE_DIR` nem `NS4_GPU_BATCH_CAPTURE_1Y_FAMILY`. Exportar variáveis só no shell/ADB não garante que o app as receba.

### Entrega necessária

1. Crie modo opt-in de **um único boot** via marcador dentro de `h.config.files` (por exemplo `2a-frontier-capture-once`). Quando presente, antes de iniciar threads, consuma o marcador e crie uma pasta nova e exclusiva, sem sobrescrever nem apagar captura anterior (por exemplo `h.config.files/2a-frontier-capture-<run-id>`); defina `NS4_SHADER_PROBE_DIR` para essa pasta e `NS4_GPU_BATCH_CAPTURE_1Y_FAMILY=1`, e registre `ANDROID_GAME_FRONTIER_CAPTURE enabled=1 path=...`. Sem marcador, faça `unsetenv` explícito nas duas variáveis e registre `enabled=0`. Se a criação falhar, não habilite captura parcialmente: registre o erro e siga sem probe. Documente como rearmar se a captura não for produzida. Não apague artefatos.
2. Faça um boot original com captura. Colete `.bin`, runtime/status/screenshot, recibos e SHA/tamanho. Busque shader windows, CBUF prefixes e `kickoff-batch`/`NS4GPUB2`. Se o batch não for capturado, investigue elegibilidade real (`live_1y_candidate`, callback, guard, limites); não crie outro formato nem relaxe proteção.
3. Use o runner/target real para invocar `--kickoff-replay <capture> <sha> <shader_dir>` com `NS4_PRIVATE_SHADER_INVENTORY=2` e `NS4_SHADER_PROBE_DIR` de saída. Confirme `MAXWELL_INVENTORY_SUMMARY ... source=planner_without_draws guest_commit=0`. Mode `2` só funciona dentro de `--kickoff-replay`; exportá-lo no boot normal não executa inventário. Atenção: depois do passe de inventário, a função continua para o replay privado normal, que pode executar draws via Vulkan em backing privado; permanece `guest_commit=false`, mas não é uma ferramenta que apenas imprime metadados. O passe inventory usa batch vazio e não simula writes de rasterização, então draws posteriores que dependam desses writes podem ter inventário incompleto. Mode `1` é apenas hint inicial e não substitui o planner efetivo. Não presuma que o binário CLI esteja dentro do APK: audite o target/runner antes de invocar.
4. Desative a captura antes de medir FPS; não deixe probes pesadas em boot de desempenho.

---

## 5. Corrigir o shader e investigar `MISSING_WAITER`

### Perfil e tradução do shader — não inventar ferramenta

**Limite real do backend atual:** no snapshot auditado, `nce-runtime/src/shader_cache.cpp` só carrega/valida SPIR-V já produzido e o catálogo `shader_pairs.v1` (Maxwell VS/FS + layout de vértices → hashes SPIR-V); não é um tradutor Maxwell. `maxwell_mrt_shader.hpp` diz explicitamente que sua auditoria limitada não é translator. `maxwell_1y_shader_proof.hpp` aceita certificados locais estritos opcionais (`maxwell_1y_proofs.local.inc`), não tradução genérica. Confirme isso no checkout vivo. **Não diga que traduziu Maxwell se apenas copiou/renomeou bytes, não invente SPIR-V e não crie um decoder improvisado de toda a ISA.**

A referência que resolve essa lacuna é o **tradutor Ryujinx/Ryubing MIT já integrado ao P5R Android v0.5.13 (`3afe5bc`)**. O README e `docs/nvn/TRANSLATOR.md` do tag documentam `tools/maxwell/spirv_harness`, patches locais no translator e o uso de `Ryubing` commit `a82350bb77` (`https://codeberg.org/Software_arch/Ryubing/archive/a82350bb77.tar.gz`). A ferramenta host pode ser compilada com .NET 10 via `dotnet build tools/maxwell/spirv_harness/SpirvHarness.csproj -c Release -m:2`; o harness aceita um bloco/control section individual ou `--batch`. P5R usa a mesma base para NativeAOT Android, mas **não introduza tradução no render thread**: primeiro prefira harness host/offline para gerar o par capturado e preencher o cache que NS4 já carrega. Referências exatas:
- `https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/docs/nvn/TRANSLATOR.md`
- `https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/games/p5r/tools/build_harness_android.sh`
- `https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/games/p5r/import/p5r_import_jni.cpp`

Adote o mínimo necessário do harness e dos patches P5R; fixe o commit Ryubing, preserve `LICENSE.txt`/MIT e os avisos/notices, registre origem e SHA dos arquivos importados. Não transplante o importer P5R, loader, serviços, game data ou seu runtime inteiro. A documentação P5R relata tradução de milhares de programas daquele jogo; isso demonstra a viabilidade da tecnologia, **não** garante que este shader ou todos os shaders de Storm 4 sejam suportados.

Para o par atual:
1. Verifique a interface real do harness (`StaticGpuAccessor`, parser do SPH/control section, opções e queries) e as patches do tag P5R. O translator precisa do bloco Maxwell de código, SPH/stage e respostas para queries da GPU; o documento P5R descreve SPH de 0x50 bytes, program start em control `+0x708` para graphics, e constant bank 1 para desvios indiretos. Não assuma que o arquivo de 4.048 bytes capturado já contém todo o control section nem que pode ser passado sozinho. O endereço observado `...030` sugere um possível offset `+0x30`; confirme com bytes/registradores e capture o restante exato usando a instrumentação existente, sem ranges especulativos.
2. Implemente um adaptador offline para reconstruir a entrada esperada pelo harness a partir de `NS4GPUB2`, `draw-vertexb`, `draw-fragment`, prefixos CBUF e estado Maxwell capturado. Cada resposta de `IGpuAccessor`/consulta dinâmica precisa vir de estado comprovado (registradores, CBUF, TIC/TSC, viewport/target); não copie respostas estáticas de P5R sem demonstrar equivalência. Logue queries não resolvidas e falhe fechado.
3. Traduza VertexB e Fragment com o stage correto. Gere SPIR-V compatível com Vulkan 1.1 do POCO (tente `--target-env vulkan1.1` se suportado pelo harness); valide com `spirv-val --target-env vulkan1.1` quando disponível. Confirme módulos e entry points com `shader_cache.cpp`; não aceite apenas `rc=0` do translator.
4. Integre os módulos ao **cache já existente**: `cache/<SPIR-V-SHA>.spv` e uma linha exata em `shader_pairs.v1` para os SHAs Maxwell completos e `vertex_layout` confirmado. Reuse `stage-local.sh`/fluxo canônico de staging. Não crie segundo catálogo/cache.
5. Mesmo com SPIR-V válido, classifique o perfil de recursos e a rasterização do draw no caminho Maxwell existente: atributos e stride, CBUF realmente lido, texturas/samplers se usados, target/formato/layout, OMAP, blend/write masks/depth/stencil e DrawArrays. Tradução não prova ABI de recursos. Teste negativos para SHA divergente, control/SPH truncado, CB offset/size, atributo incompleto, formato/target/OMAP/estado incompatível. Todo par ou estado desconhecido continua fail-closed.

Se o dotnet/harness não estiver disponível, verifique primeiro ferramentas já instaladas e use a configuração host/offline documentada do P5R; não faça instalação global ou download gigante sem necessidade. Se não for possível reconstruir a entrada do translator a partir das capturas existentes, faça a captura adicional mínima pelo caminho existente. Se continuar impossível, não fabrique um perfil: deixe o bloqueio técnico preciso, mas continue os outros avanços seguros (correlação do guard, próximos recibos e performance independente) e produza checkpoint. Depois de testes/build, rode boot original no POCO sem probe; siga pares desconhecidos seguintes até o menu ou o próximo bloqueio comprovado.

### `MISSING_WAITER` — problema observado separadamente

O log registra `NCE_RENDER_GUARD_REJECT worker=40004 reason=MISSING_WAITER peer=20001` e também `peer=4001f`, além de `NCE_RENDER_MAIN_GUARD_DETAIL` com `entered != completed` e `mutex_wait=1`. Causalidade com o shader miss ou com SCHEDULE **não está comprovada**; relatórios anteriores também viram `MISSING_WAITER`.

`render_ranges_guard` constrói `peers` a partir de threads/estado de worker; `ProcessSynchronization::with_parked_ranges` exige que cada handle passado exista em `p.active` (waiters registrados) e retorna `MissingWaiter` se ausente. Trace a diferença entre peers executando e waiters registrados. Use `try_observe_waiters`, boundaries/admission, owner/caller/tag/key, estado do worker e contadores entered/completed para localizar a corrida/contrato exato. Faça logging limitado à primeira falha, sem custo por frame.

Correlacione o registro por timestamp, transação, worker e range com o `MAXWELL_SHADER_PROFILE_MISS` e com o stop físico. Corrija somente a origem comprovada se o `MISSING_WAITER` realmente bloquear o commit/continuação dessa transação; se for independente e não impedir a fronteira atual, registre-o como pendência separada e não desvie a execução inteira para uma investigação sem impacto imediato. Adicione testes para waiter ativo, peer em execução, callback/mutex, waiter acordado/removido e corrida de wake/park/lost wake. **Não** remova peers às cegas, ignore MissingWaiter, retorne sucesso falso, invente ACK, aumente timeout para mascarar ou publique memória enquanto outro peer pode acessá-la. Se não provar quiescência, mantenha a recusa.

---

## 6. Desempenho: ganhos altos, mas seguros e medidos

Baseline físico recente:

| Medição | Mediana |
|---|---:|
| Android WSI work | 4,271 ms |
| Vulkan setup / record | 1,492 / 0,103 ms |
| Vulkan submit+wait / readback | 5,272 / 3,411 ms |
| Live single-pass, 13 draws: elapsed | 480,856 ms |
| 13 draws: planner_exclusive / execute | 269,868 / 189,450 ms |
| 12 draws elapsed | 435,628 ms |
| 1 draw / 2 draws elapsed | 81,836 / 57,069 ms |

Conversão: os campos originais terminam em `_us`; a tabela os apresenta em milissegundos. `plan_us` inclui subtarefas; não some com `planner_exclusive_us`. O lote de 13 draws não está provado como contendo o shader miss atual. A mediana WSI (~4,27 ms) não explica ~1 FPS.

Depois de desbloquear o draw e avançar o boot, aplique nesta entrega a otimização de maior impacto sustentada pelo profile atual — sem refactor global especulativo:

- Reduza trabalho repetido do planner (parse/lookup/resolve/hash/cópia) em `MAXWELL_LIVE_SINGLE_PASS` se medição localizar custo; reutilize `LiveGpuPlan`, `PrivateDrawStream`, `DrawSnapshot`, `DrawReplay` e `DrawReplayBatch` (até 16 draws / orçamento padrão 64 MiB). Não crie segundo planner/snapshot/replay/journal.
- Audite `execute_vulkan_draw`: atualmente o perfil aponta submit/wait e readback por draw. Determine exatamente onde o CPU precisa do resultado de cada draw. Considere batch **síncrona dentro da transação NVDRV** apenas entre draws cuja dependência foi provada; preserve ordem, clears, aliases, surfaces, depth/stencil, writebacks, reports, commit atômico, notifications, syncpoint e fence. Nunca adie visibilidade guest.
- Adapte do P5R apenas o padrão `Bound` state cache por command buffer e render-pass persistente entre draws compatíveis, se não existir equivalente no checkout. Invalide em reset/fim do pass/troca de attachment/formato/layout. Reuse os caches Vulkan existentes (pipeline, command/fence, descriptor, staging, texture, attachment).
- Não implemente agora `NX_PIPELINED`, frames-in-flight assíncronos, deferred guest writebacks, pipeline cross-frame ou chunks fixos de 150 draws. Um único submit por grupo só é permitido se não houver dependência CPU/readback intermediária.
- `NS4_VK_RESIDENT_COLOR` já existe como cache por igualdade exata de conteúdo, não como tracker geral de identidade/alias; mantenha off por padrão, salvo A/B novo que prove ganho. Não crie outro surface cache.
- Não priorize WSI. Não reduza resolução/qualidade nem adicione FSR sem confirmar opção suportada e fazer A/B reversível.

A/B físico no mesmo POCO, 1120×630, mesma cena/configuração, idealmente 3 pares por variante. Exija equivalência de pixels/outputs, writes/deltas, reports, ordem, syncpoints/fences e estado guest. Só mantenha a mudança se houver ganho reprodutível (alvo inicial ≥8% no lote quente) e nenhum caso de 1–2 draws regredir >5%. Replay privado com `guest_commit=false` não é FPS. Meça frame-time/FPS/VI físico; 30 FPS = 33,3 ms por frame.

---

## 7. Ports de referência — adoção seletiva

Antes de adaptar, confirme o equivalente no NS4, leia só os arquivos necessários, registre SHA do donor e licença. Não copie árvores inteiras.

**P5R Android v0.5.13 / `3afe5bc`** — referência principal tanto para o tradutor Ryujinx/Ryubing Maxwell→SPIR-V (incluindo harness offline e patches) quanto para `Bound` state cache, render-pass persistente, retirement por fence e redução de permutações. O repositório reportou manutenção encerrada; trate este tag como referência congelada, não como runtime para transplantar inteiro:
- Release: https://github.com/Brandon04Gonzalez/p5r-android/releases/tag/v0.5.13
- `nvn_frames.cpp`: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_frames.cpp
- `nvn_draw.cpp`: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_draw.cpp
- `nvn_pipeline.cpp`: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_pipeline.cpp
- Ryujinx translator notes: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/docs/nvn/TRANSLATOR.md
- Host/Android harness build: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/games/p5r/tools/build_harness_android.sh
- Ryubing MIT source archive: https://codeberg.org/Software_arch/Ryubing/archive/a82350bb77.tar.gz

P5R v0.5.13 também cita shader prewarm, staging/spill pools, big-core isolation e HandleSlot cache. Affinity já existe no SCHEDULE; não replique pools/caches sem profiling. Releases P5R tomaram decisões diferentes sobre chunking em Mali/Xclipse e MediaTek/Mali; não copie chunks fixos para o Mali-G57 MC2.

**NieR Android v0.2.7 / `05e8264`** — referência de snapshot lifetime, range merge e staging spill:
- Release: https://github.com/Brandon04Gonzalez/nier-android/releases/tag/v0.2.7
- `nvn_written.cpp`: https://raw.githubusercontent.com/Brandon04Gonzalez/nier-android/05e8264/runtime/src/nvn/nvn_written.cpp
- `nvn_frames.cpp`: https://raw.githubusercontent.com/Brandon04Gonzalez/nier-android/05e8264/runtime/src/nvn/nvn_frames.cpp

Use pools só se a pressão de alocação/cópia for medida. NS4 já possui publish-delta/NEON; não replique.

**P4AU Android** (https://github.com/Brandon04Gonzalez/p4au-android) é suplementar: `main` é mutável; fixe `git rev-parse HEAD`, confirme variante Android e licença. Progresso público recente inclui Wonder/macOS; não use esses FPS como prova para POCO.

`switch2pc`/Ryujinx já contribuíram para NVDRV/GPFIFO/MME/GOB/DMA/2D no NS4: consulte só semântica ainda não demonstrada, sem reimplementá-los. Não copie código GPL do Mesosphere para o runtime MIT.

---

## 8. Sistemas que já existem — não duplicar

Preserve e reutilize: apresentação Vulkan/WSI Android + FPS/VI; NVDRV/GPFIFO/MME/B197/GOB/DMA/2D/902D/syncpoints/fences; `MAXWELL_LIVE_SINGLE_PASS`; `LiveGpuPlan`/`PrivateDrawStream`/`DrawSnapshot`/`DrawReplayBatch`; `MaxwellSurfaceJournal`, detile memo e digest cache; `native_publish_delta` NEON; SCHEDULE (priority, fast cores, retirement mask e unchanged payload); caches de pipeline/commands/fences/descriptors/staging/textures/attachments; shader recognizers e `NS4_VK_RESIDENT_COLOR`.

Antes de qualquer nova classe/cache/captura, prove por busca e teste que não existe equivalente. Não crie segundo NS4GPUB2, shader registry, planner, replay, journal, retirement, writeback diff ou renderer paralelo.

---

## 9. Build, validação e retorno

- Testes dirigidos/regressão e suíte relevante existente.
- Build Android completo com NDK existente, `.so`/APK e logs; instale no POCO e execute o jogo original via runner canônico. Mantenha NCA no aparelho (`nca_transferred_bytes=0`).
- Boot físico sem probe, screenshot, runtime head/tail/profile, FPS/VI/presents/fence e primeiro bloqueio restante.
- `git diff --check`, status/stat, APK SHA-256 e hashes dos artefatos.
- Gere `RETURN_EVIDENCE.zip` com `status.json` (`2A_OPEN`/`2A_CLOSED` e motivo), HEAD/diff/manifest/runner, testes/build/install, runtime logs, screenshots, FPS/VI, captures `.bin` e recibos, A/B separado entre `private` e `physical` e `guest_commit` explícito. Não inclua NCA, chaves nem saves.
- Runner deve validar arquivos obrigatórios/SHA sem apagar resultados anteriores.

Se POCO/ADB não estiver disponível, faça o código, testes e build possíveis e deixe comando físico reproduzível; declare `POCO_VALIDATION=NOT_RUN`, sem inventar FPS/menu.

Se o contexto Flash Free acabar, deixe a árvore compilável e atualize `CONTINUITY_2A_DEEPSEEK.md` (ou relatório canônico existente) com arquivos alterados, testes/build reais, SHA/capturas, gate aberto e **próxima ação concreta**. Não comece outro refactor no último instante.

**2A_CLOSED somente quando:** menu principal original visível no POCO e navegável/confirmável com input real, em execução estável, não frame isolado. Caso contrário `2A_OPEN`. Menu não prova gameplay nem 30 FPS; continue perseguindo jogabilidade/performance, sem declarar o jogo concluído.

### Ordem final de execução

1. Auditar e preservar GPU SCHEDULE e todo o trabalho 2A anterior já integrado.
2. Ativar a captura única existente; obter shader windows/CBUF/NS4GPUB2 e autenticar os bytes.
3. Implementar e testar o perfil Maxwell estrito do DrawArrays de seis vértices; correlacionar `MISSING_WAITER` e corrigi-lo nesta etapa somente se for um bloqueio causal do mesmo commit.
4. Fazer boot original no POCO; não parar no primeiro shader conhecido: seguir cada novo bloqueio distinto, capturar e corrigir com evidência até o menu ou até esgotar os meios verificáveis.
5. Quando o caminho funcional voltar a avançar, aplicar a otimização de maior impacto que o profile atual justifique, com equivalência e A/B físico; se o bloqueio funcional ainda consumir o orçamento, priorize o jogo e deixe a otimização bem delimitada no checkpoint.
6. Gerar `RETURN_EVIDENCE.zip` e informar avanço, pendências e FPS realmente medido.

**Faça alterações reais. Não troque correção guest por uma tela artificial ou benchmark privado.**
