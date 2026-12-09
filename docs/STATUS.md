# Status do NS4Android

**Checkpoint:** 09/12/2026 · **Fase:** 2A GPU FRONTIER · **Resultado:** parcial,
experimental e **não jogável**.

O runtime já executa o boot original e produz apresentação Vulkan, mas ainda não
alcançou o menu principal original. Esta página separa o que foi confirmado por
teste, o que foi observado no dispositivo, o que é hipótese e o que é plano.

## Resumo

| Área | Estado |
|---|---|
| Loader NSO/NPDM, NCE ARM64, memória, threads e IPC | Implementado; coberto por contratos host |
| RomFS e leitura de conteúdo autenticado | Implementado; coberto por contratos host e replays |
| Tradução Maxwell → Vulkan | Parcial; draws são emitidos, mas o draw B197 não tem perfil de recursos |
| VI, snapshots e apresentação Android | Observado no POCO; snapshots 1Z verificados |
| GPU SCHEDULE (2A) | Aplicado e medido em replay privado; sem ganho de FPS end-to-end comprovado |
| Menu principal e jogabilidade | **Não alcançados** |

## Confirmado por testes

- Build host Linux com CMake e C++20; **29/29 contratos CTest aprovados** em
  09/12/2026.
- O checkpoint 1Z reportou Python **35/35** e CTest **28/28**; nesta publicação
  apenas o CTest host foi reexecutado (29/29).
- Contratos cobrem, entre outros, NSO, IPC, RomFS, memória, stack alias,
  sincronização, Maxwell depth/replay, transporte do viewer, ABI NVN e
  continuidade AM.
- Os testes não usam dados do jogo incluídos no repositório; fixtures pequenas
  são próprias ou sintéticas.

## Observado no dispositivo

Dispositivo de referência: POCO M4 Pro 4G (Helio G96, Mali-G57 MC2, 8 GB,
Android 13/API 33).

- Boot original com autenticação dos seis NSOs e do NPDM, sem transferência de
  NCA do jogo (`nca_transferred_bytes=0`) e com `boot_return=0`.
- 18 recibos de apresentação do guest e fence `49:3558`.
- FPS entre 0,997 e 1,331 antes da parada; depois, zero.
- Worker `0x40004` terminou em `WORKER_UNSUPPORTED_HOST_STOP`; a main parou em
  `pc=7000f28c08`.
- Snapshots VI verificados da continuidade 1Z: seletor de idioma, Bandai Namco,
  CRIWARE e CyberConnect2, com o boot `original-title-atlas-complete` até VI671.

## GPU SCHEDULE da 2A

O schedule foi aplicado ao runtime e medido em um replay privado de 13 draws:

| Métrica | Resultado |
|---|---|
| Comparações de schedule | 18.546 |
| Elisiões | 14.826 |
| Recibos de prioridade | 3 |
| `NS4_FAST_CORE_SCOPE` | 8 → 2 |
| Aposentadorias elididas | 572 |
| Replay de referência | 900.132,5 µs |
| Replay candidato | 738.188,0 µs |
| Speedup no replay | 1,21938× |
| `guest_commit` | `false` |

Esse número é um ganho do replay privado, **não** uma melhoria de FPS
end-to-end. O caminho físico continuou limitado pelo draw B197.

## Bloqueio atual: draw B197

O draw que interrompe a progressão é não indexado, alvo `1120x630`:

- `BEGIN 0x586=4`, `0x35d=0`, `0x35e=6`, `END 0x585=0`.
- VS `0x406170030`, SHA-256 `072162e3abef79131f30d42721d424acc82929504ac6f8805a59faa6a4318e53`.
- FS `0x406180030`, SHA-256 `6287761515f286d53fbe36b0b6fb9b95ee81991f70075a2763229fe535227ab6`.
- Erro: `MAXWELL_SHADER_PROFILE_MISS`.

A causa indicada por `MISSING_WAITER` em `render_ranges_guard` ainda não foi
provada. O próximo passo é implementar o perfil de recursos Maxwell desse draw
e revalidar o mesmo caminho transacional do single-pass.

## Classificação do estado

| Categoria | Itens |
|---|---|
| **Implementado e testado** | Loader, NCE, IPC, RomFS, memória, sincronização, contratos Maxwell/NVN |
| **Observado fisicamente** | Boot original, snapshots 1Z, 18 presents, fence `49:3558`, parada do worker |
| **Hipótese / diagnóstico** | Relação entre `MISSING_WAITER` e a parada; ganho do schedule fora do replay privado |
| **Planejado, não executado** | Perfil Maxwell do B197 e avanço até o menu principal (pacote R4) |

O [pacote R4](../NS4Android_2A_DEEPSEEK_FRONTIER_R4/PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md)
é uma proposta de trabalho e **não** representa implementação concluída.

## Evidência local

Os relatórios podem apontar para `nce-runtime/build/` e `nce-runtime/reports/`.
Esses diretórios contêm capturas, dumps e logs de execução, são ignorados pelo
Git e não estão disponíveis em um clone público. Nenhum serial de dispositivo,
caminho pessoal, chave ou dado do jogo é publicado.

## Próximo objetivo

Implementar o perfil de recursos Maxwell do draw B197, preservar a apresentação
nativa e o input existentes, e só declarar progresso quando o **menu principal
original estiver visível e navegável por input real no dispositivo**. Boot,
snapshot, fence ou tela preta não satisfazem esse critério.
