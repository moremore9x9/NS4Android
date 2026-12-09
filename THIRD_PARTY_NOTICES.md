# Avisos de terceiros

Este arquivo resume os componentes de terceiros efetivamente adaptados pelo
NS4Android. Os textos integrais e os avisos de copyright estão em
[nce-runtime/THIRD_PARTY_NOTICES.md](nce-runtime/THIRD_PARTY_NOTICES.md) e
[nce-runtime/third_party/notices/](nce-runtime/third_party/notices/).

## Componentes adaptados

| Origem | Revisões documentadas | Uso no NS4Android | Licença |
|---|---|---|---|
| P5R/P4G Android runtime (BelmanteGu/Brandon) | `3b4ce9e07542b0d20f04b27909f3fc5cce445793`, `c1ac91102749e2335971aaad658b70f20270feab`, `3afe5bcb20306f3eba823b8174787178edbb0765`, `8c905302b347949e97e52a136cf478079c846cfc` | Transições AArch64, encodings, LZ4, mecanismos de engine/tarefas/processos e princípio de RomFS | MIT |
| Ryujinx / Ryubing | `ed32cd6999f76d056f1bc48e438147f34fd6d3a2` | Regras de GPFIFO, MME e fence; decodificação BC3; views de textura | MIT |
| switch2pc | `4407ae46c8fc33e9877e64440d6f205aed2d902a` | Partes da implementação NVDRV em `src/ipc.cpp` | MIT |
| P5R runtime | `c1ac91102749e2335971aaad658b70f20270feab` | Princípio de reuso de staging Vulkan após conclusão | MIT |

Os avisos integrais de MIT estão em
`nce-runtime/third_party/notices/P4G-MIT.txt`,
`P5R-ROMFS-MIT.txt`, `Ryujinx-MIT.txt` e `switch2pc-MIT.txt`.

## Componentes examinados, não incorporados

Os componentes gráficos, importer e kernel dos projetos doadores foram
consultados, mas não foram copiados para o runtime. Referências ao Mesosphere
foram usadas apenas para semântica; nenhum código GPL do Mesosphere foi
incorporado. Dependências de outros runtimes (SDL3, shaderc, volk, VMA, ImGui,
FFmpeg, Opus e outras) conservam suas próprias licenças caso venham a ser
incorporadas no futuro.

## Dados do jogo

O repositório não distribui ROMFS, ExeFS, NCA, NSP, XCI, NRO/NSO do título,
firmware, ticket, chaves, saves ou qualquer material proprietário. Testes que
usam o jogo leem uma cópia legítima fornecida localmente pelo usuário.

## Licença do projeto

Nenhuma licença de redistribuição foi escolhida para o código próprio do
NS4Android. Os avisos acima cobrem apenas os trechos de terceiros e não
concedem direitos sobre o jogo ou sobre o restante do projeto.
