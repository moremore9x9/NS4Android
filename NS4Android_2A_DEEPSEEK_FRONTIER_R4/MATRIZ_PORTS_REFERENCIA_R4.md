# Matriz de ports — adoção seletiva para 2A GPU FRONTIER R4

| Referência | Versão / pin | Ideias úteis | Não copiar / ressalvas |
|---|---|---|---|
| P5R Android | v0.5.13, `3afe5bc`; Ryubing `a82350bb77` | Translator Maxwell→SPIR-V MIT (Ryujinx/Ryubing), harness offline `tools/maxwell/spirv_harness` + patches; `Bound` state cache por command buffer; render-pass persistente quando attachments/estado são compatíveis; retirement vinculado a fence; redução de permutações; conceitos de staging/spill pool e shader prewarm | Não copiar `NX_PIPELINED`, frames-in-flight, deferred guest writebacks ou chunk fixo; affinity já existe no SCHEDULE. Verificar benefício no Mali-G57 MC2. |
| NieR Android | v0.2.7, `05e8264` | Lifetime/pooling de snapshots, range merge, staging spill sob pressão de memória comprovada | Não duplicar `native_publish_delta` ou NEON, que já existem no NS4. |
| P4AU Android | branch `main` mutável | Comparar padrões de `nvn_frames.cpp`/`nvn_draw.cpp` como referência suplementar | Antes de usar, fixar `git rev-parse HEAD`, confirmar branch/arquivo/variante e licença; desempenho público recente refere-se a Wonder/macOS, não prova para POCO. |
| switch2pc / Ryujinx | já adaptados no NS4 | Esclarecer apenas semântica Maxwell/NVDRV que permaneça sem prova | Não reimplementar GPFIFO, MME, GOB, DMA, 2D/902D ou superfícies existentes. |

## Arquivos e fontes

### P5R
- Translator notes: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/docs/nvn/TRANSLATOR.md
- Host/Android harness build: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/games/p5r/tools/build_harness_android.sh
- Ryubing archive (MIT): https://codeberg.org/Software_arch/Ryubing/archive/a82350bb77.tar.gz
- Release: https://github.com/Brandon04Gonzalez/p5r-android/releases/tag/v0.5.13
- Frames: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_frames.cpp
- Draw: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_draw.cpp
- Pipeline: https://raw.githubusercontent.com/Brandon04Gonzalez/p5r-android/3afe5bc/runtime/src/nvn/nvn_pipeline.cpp

### NieR
- Release: https://github.com/Brandon04Gonzalez/nier-android/releases/tag/v0.2.7
- Writeback: https://raw.githubusercontent.com/Brandon04Gonzalez/nier-android/05e8264/runtime/src/nvn/nvn_written.cpp
- Frames: https://raw.githubusercontent.com/Brandon04Gonzalez/nier-android/05e8264/runtime/src/nvn/nvn_frames.cpp

### P4AU
- Repositório: https://github.com/Brandon04Gonzalez/p4au-android
- A branch `main` é mutável; pin e licença devem ser verificados pelo agente antes de qualquer adoção.

## Observação sobre o translator

O checkout NS4 auditado contém `shader_cache.cpp` para carregar SPIR-V precompilado/catálogo, não um compilador Maxwell genérico. `maxwell_mrt_shader.hpp` é auditoria limitada e declara não ser translator; `maxwell_1y_shader_proof.hpp` são certificados locais opcionais. O harness P5R/Ryubing resolve a lacuna como referência tecnológica, mas exige entrada completa (código, SPH/control section e respostas de GPU accessor). O adaptador deve derivar esses dados do estado capturado do NS4; não copiar respostas estáticas de P5R cegamente.

## Regras

1. Auditar o sistema equivalente no NS4 antes de portar.
2. Adaptar o menor padrão necessário; não transplantar árvore inteira.
3. Registrar donor, commit SHA e licença.
4. Não assumir que um benchmark de Mac/Apple GPU/Adreno se aplica a Mali-G57 MC2.
5. Não copiar código GPL do Mesosphere para o runtime MIT.
