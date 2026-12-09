# Auditoria — GPU SCHEDULE executado (evidência 08/12/2026)

## Fontes examinadas

- `return-evidence(20261208-225457).zip`: patch aplicado, build/instalação, testes e replay privado.
- `return-evidence(20261208-225607).zip`: observação física posterior no POCO.
- `source-snapshot.zip` do segundo retorno: leitura de `ipc.cpp`, `process_sync.cpp`, `tests/integration/boot_thread.cpp`, `android/ns4game/native.cpp` e `vulkan_draw.cpp`.

## Resultado de aplicação

| Item | Resultado observado |
|---|---|
| GPU SCHEDULE | `patch=APPLIED` |
| APK | produzido e instalado com `Success` |
| APK SHA-256 | `e9b2d18fcfa0c217d98ad2a1551b5ae05dd3d477680cf498704d57b70ec7cecf` |
| NCA transferido | 0 bytes |
| Schedule tests | 18.546 comparações; 14.826 elisions em testes |
| AM tests | 115 comparações; 7 priority sync comparisons |
| Replay privado de 13 draws | `PASS_PRIVATE_DIFFERENTIAL`; 900.132,5 µs (900,133 ms) referência; 738.188,0 µs (738,188 ms) candidato; speedup 1,21938; `guest_commit=false` |

## SCHEDULE comprovado no runtime

- 3 `NCE_THREAD_PRIORITY`: handles `40014`, `40015`, `40016`, prioridade `54`, `result=0`.
- 3 `NS4_FAST_CORE_SCOPE`: `before=8 selected=2`.
- 572 `NS4_NATIVE_RETIREMENT_ELIDED`.
- Nenhum `NS4_FAST_CORE_RESTORE_FAILED`.

Não refazer SVC priority, afinidade host, retirement mask ou reuse payload.

## Observação física posterior

- `status=COLLECTED`, `stage=observation`, `rtld_enter_requested=true`.
- 18 guest present receipts; último `seq=780`, `nvmap=26`, fence `49:3558`.
- `boot_return=0`, worker `40004` termina por `WORKER_UNSUPPORTED_HOST_STOP`.
- `main_stop=pc=7000f28c08`.
- Tela final não é o menu principal; FPS antes da parada ~0,997–1,331 e depois 0.
- `nca_transferred_bytes=0`.

## Bloqueio Maxwell

- B197 MME: `BEGIN 0x586=4`, `0x35d=0`, `0x35e=6`, `END 0x585=0`.
- DrawArrays de seis vértices; não indexado; `r64f=0x181d`, FS OMAP `0x0f`.
- VS SHA-256: `072162e3abef79131f30d42721d424acc82929504ac6f8805a59faa6a4318e53`.
- FS SHA-256: `6287761515f286d53fbe36b0b6fb9b95ee81991f70075a2763229fe535227ab6`.
- VA VS `0x406170030`, FS `0x406180030`, target `1120x630`.
- Window de cada estágio `0xfd0` (4.048 bytes). No campo do log, `0x600/0x601` são IDs NVMap, não comprimentos.
- Erro: `MAXWELL_SHADER_PROFILE_MISS`, seguido por `unsupported("par Maxwell sem perfil de recursos implementado")`.
- `MISSING_WAITER` também aparece em `render_ranges_guard`. Causalidade com shader miss/SCHEDULE não comprovada.

## Medições físicas relevantes

| Métrica | Mediana |
|---|---:|
| ANDROID_WSI_COST work | 4,271 ms |
| MAXWELL_VK setup | 1,492 ms |
| MAXWELL_VK record | 0,103 ms |
| MAXWELL_VK submit + wait | 5,272 ms |
| MAXWELL_VK readback | 3,411 ms |
| MAXWELL_LIVE_SINGLE_PASS draws=13 elapsed | 480,856 ms |
| draws=13 planner_exclusive | 269,868 ms |
| draws=13 execute | 189,450 ms |
| draws=12 elapsed | 435,628 ms |
| draws=1 elapsed | 81,836 ms |
| draws=2 elapsed | 57,069 ms |

As medições de runtime estão em milissegundos nesta tabela (conversão dos campos `_us`). `plan_us` inclui subtarefas e não deve ser somado a `planner_exclusive_us`.

## Lacunas relevantes

- Os retornos não contêm `MAXWELL_RESOURCE_CAPTURE` nem `MAXWELL_BATCH_CAPTURE` para o draw recusado.
- O código já implementa `debug_draw_resource`, `NS4GPUB2`, `NS4_GPU_BATCH_CAPTURE_1Y_FAMILY`, `--kickoff-replay` e inventory mode 2.
- `android/ns4game/native.cpp` não liga `NS4_SHADER_PROBE_DIR` nem `NS4_GPU_BATCH_CAPTURE_1Y_FAMILY`; variáveis do shell não bastam para o processo Android.
- Inventory mode 2 é acionado durante `--kickoff-replay`, não simplesmente ao exportar a variável durante o boot comum.
## Lacuna do backend de shader e referência prioritária

O snapshot NS4 auditado tem `nce-runtime/src/shader_cache.cpp`, que apenas valida/carrega SPIR-V pretraduzido por `shader_pairs.v1` (SHAs Maxwell VS/FS + layout → SHAs SPIR-V). `maxwell_mrt_shader.hpp` declara que sua auditoria limitada não é tradutor; `maxwell_1y_shader_proof.hpp` aceita certificados locais opcionais, não tradução genérica. Portanto, o prompt não deve mandar o agente procurar um tradutor Maxwell genérico dentro do NS4 como se já existisse.

P5R Android v0.5.13 (`3afe5bc`) documenta e usa o tradutor Maxwell→SPIR-V do Ryujinx/Ryubing MIT por meio de `tools/maxwell/spirv_harness`, com patches locais e harness host/offline; source pin Ryubing `a82350bb77`. A entrada exige bloco de código, stage/SPH/control section e respostas corretas do GPU accessor; a janela NS4 de 4.048 bytes não deve ser presumida suficiente isoladamente. O destino de integração deve ser o cache NS4 existente (`shader_pairs.v1` + `cache/<SHA>.spv`), sem criar outro catálogo.
