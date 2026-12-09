# Organização do repositório

O NS4Android mantém o código e a documentação de engenharia no Git. Dados do
jogo, builds locais e evidências brutas ficam fora do histórico.

## Mapa

| Caminho | Conteúdo | Política |
|---|---|---|
| `README.md` | Visão geral, estado e início rápido | Versionado |
| `docs/` | Status, build, mapa e avisos de terceiros | Versionado |
| `nce-runtime/` | Runtime principal (loader, NCE, IPC, RomFS, Maxwell, Vulkan) | Versionado |
| `nce-runtime/include/nce/` | Headers e contratos do runtime | Versionado |
| `nce-runtime/src/` | Implementação C++ e assembly | Versionado |
| `nce-runtime/tests/` | Contratos host, integração e fixtures pequenas | Versionado |
| `nce-runtime/tools/` | Replays, probes, validadores e automação | Versionado |
| `nce-runtime/docs/` | Arquitetura, handoff e relatórios consolidados | Versionado |
| `nce-runtime/third_party/notices/` | Textos de licença de componentes adaptados | Versionado |
| `android/ns4game/` | Aplicativo Android atual e scripts de build | Versionado (fontes) |
| `android/ns4viewer/` | Visualizador de snapshots para depuração | Versionado (fontes) |
| `ns4_recovery_tools/` | Coleta e verificação de artefatos de recuperação | Versionado (scripts) |
| `experiments/` | Utilitários independentes de análise | Versionado |
| `private/` | Dados originais do jogo, chaves, tickets e metadados locais | **Ignorado; nunca publicar** |
| `references/` | Árvores de referência de terceiros | **Ignorado; não distribuir** |
| `nce-runtime/references/` | Referências locais usadas por ferramentas/probes | **Ignorado; não distribuir** |
| `nce-runtime/build/` | Builds CMake/NDK, APKs, keystore local e caches | **Ignorado; manter local** |
| `nce-runtime/reports/` | Logs, capturas, dumps e evidências de execução | **Ignorado; manter local** |
| `analysis/` | Projetos e saídas de análise estática | **Ignorado; manter local** |
| `.omo/` | Estado de sessão de agentes | **Ignorado; nunca publicar** |

## O que entra no Git

- Fontes C, C++, assembly, Java e scripts próprios.
- `CMakeLists.txt`, manifests Android, scripts de build e configuração de
  toolchain sem dados pessoais.
- Testes, fixtures pequenas e autorizadas, validações e automação.
- Documentação técnica, relatórios resumidos e instruções reproduzíveis.
- Avisos e licenças de componentes de terceiros efetivamente usados.

## O que fica fora do Git

- ROMFS, ExeFS, NCA, NSP, XCI, NRO/NSO do jogo, firmware, tickets, chaves,
  certificados, saves, perfis e qualquer dado original ou extraído.
- APK, AAB, `.so`, `.o`, `.a`, caches, símbolos, CMake/Ninja/Gradle e builds
  intermediárias.
- Keystores Android, `local.properties`, `.env`, tokens, credenciais e chaves
  SSH.
- Capturas brutas, dumps de GPU/memória, logs extensos e artefatos de evidência.
- Clones completos de projetos de referência.

## Regras para desenvolvimento futuro

1. Código-fonte e scripts no Git; builds e saídas geradas apenas localmente.
2. Dados originais do jogo e chaves sempre fora do repositório.
3. Antes de adicionar arquivos, use uma allowlist explícita; não use
   `git add -A` sem inventariar o conteúdo.
4. Releases são apenas snapshots selecionados, auditados e reproduzíveis. Não
   use Releases como backup ou armazenamento de builds antigas.
5. Git LFS somente para binários próprios necessários ao desenvolvimento, com
   tamanho e licença verificados. Nunca para builds ou dados do jogo.
6. Se um segredo ou dado proibido entrar no histórico, não faça push e não tente
   contornar a proteção do GitHub; remova a origem e rotacione a credencial.
