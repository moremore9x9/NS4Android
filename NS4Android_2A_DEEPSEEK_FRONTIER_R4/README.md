# NS4Android — DeepSeek 4.1 Flash Free · 2A GPU FRONTIER R4

Este pacote é a instrução de implementação para continuar o projeto após a execução real do GPU SCHEDULE.

## Como usar

1. Abra o checkout real `~/Project-NS4Android` no ambiente de desenvolvimento.
2. Cole integralmente `PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md` no DeepSeek 4.1 Flash Free.
3. Anexe, quando a plataforma permitir, os dois retornos `return-evidence(20261208-225457).zip` e `return-evidence(20261208-225607).zip`. O prompt já contém o estado e os dados fundamentais para que não dependa dos anexos.
4. Não aplique patches antigos de GPU SCHEDULE nem o prompt R2. O SCHEDULE já está aplicado. O prompt também lista entregas anteriores da fase 2A que devem ser preservadas, e não reimplementadas.

## Conteúdo

- `PROMPT_DEEPSEEK_4.1_FLASH_FREE_2A_FRONTIER_R4.md`: prompt mestre autocontido.
- `AUDITORIA_GPU_SCHEDULE_EXECUTADO.md`: fatos confirmados nos dois retornos físicos/build.
- `MATRIZ_PORTS_REFERENCIA_R4.md`: referência de adoção restrita, commits e limites.
- `BASELINE_2A_20261209.json`: baseline estruturado do estado atual.

O pacote inclui a lacuna real do tradutor Maxwell no backend NS4 e a rota de adaptação do harness Ryujinx/Ryubing MIT usado pelo P5R. O pacote não contém APK, patch de código ou NCA. É uma especificação de trabalho para o agente operar no checkout verdadeiro.
