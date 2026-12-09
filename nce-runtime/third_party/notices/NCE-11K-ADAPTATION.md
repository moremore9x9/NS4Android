# Adaptações P5R/P4G na fase11K

Partes de `src/engine.cpp`, `src/native_task.cpp` e `src/process_sync.cpp` adaptam os mecanismos Block/t_block/refresh/dispatch, ThreadStart/thread_entry e filas block/wake/unlock_mutex de:

- https://github.com/Brandon04Gonzalez/p5r-android/tree/3afe5bcb20306f3eba823b8174787178edbb0765/runtime/src
- https://github.com/nxdevxz/p4g-android/tree/8c905302b347949e97e52a136cf478079c846cfc/runtime/src

Copyright (c) 2026 BelmanteGu; Copyright (c) 2026 Brandon. Licença MIT integral em [P4G-MIT.txt](P4G-MIT.txt). Preservar esta licença e notices em redistribuições das partes adaptadas.

Alterações locais: ownership/generation NS4, Block no frame host, Context completo e LR original, entradas imutáveis/pools de módulos, pthread joinable com barreira e falha checked, ponteiros guest validados, filas bounded e cancelamento host distinto de resposta Horizon. Donor TLS16KiB, afinidade Android, detached raw pointer, substituição X30 e generic-success não foram incorporados. Transições assembly já adaptadas em fases anteriores continuam com seus notices históricos. Referências Mesosphere GPL foram consultadas somente para semântica.
