# Avisos de terceiros — fatia NCE11A

## Núcleo NCE e descompressão LZ4 adaptados de P4G/P5R

Trechos incorporados/adaptados: transições e macros AArch64, encodings de branch/ADR/LDR e stubSVC de `runtime/src/nce/nce.cpp`; core `lz4_block_decompress` de `runtime/src/nce/nso.cpp`. Fonte principal: P4G `3b4ce9e07542b0d20f04b27909f3fc5cce445793`. Esses dois arquivos são idênticos no P5R `c1ac91102749e2335971aaad658b70f20270feab`.

A integração NS4 acrescenta validações de bounds, contexto completo de entrada/retorno, preservação de estado host, políticaW^X e erros explícitos. O loader, kernel, missing_stub, IPC e renderer inteiros dos donors não foram incorporados. Este aviso cobre os trechos MIT utilizados; não concede direitos sobre jogo/NSO/NPDM/ROMFS do usuário.

```
MIT License

Copyright (c) 2026 BelmanteGu
Copyright (c) 2026 Brandon (the Persona 5 Royal Android port: games/p5r, runtime/src/nce and the changes for it)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Dependências examinadas mas não incorporadas

A seleção não copia nem liga os componentes gráficos/importer/kernel dos donors. As licenças deles não são substituídas pelo MIT acima: adrenotoolsBSD2 e componentesLinkerMIT; shader translatorRyubing/RyujinxMIT, runtime.NETMIT; OpusBSD; dependênciasSDL3/shaderc/volk/VMA/ImGui/FFmpeg dos outros runtimes conservam suas próprias condições. Se houver incorporação posterior, registrar os avisos das versões efetivamente usadas antes de redistribuir.

Os NSOs/NPDM/ROMFS não acompanham o binário distribuível. Os testes leem uma imagem fornecida localmente pelo usuário e não autorizam publicar conteúdo proprietário.

## switch2pc

A implementação NVDRV em `src/ipc.cpp` adapta partes de `cmd_open`,
`write_characteristics`, `ctrl_gpu_ioctl` e `as_ioctl` de
switch2pc, revisão `4407ae46c8fc33e9877e64440d6f205aed2d902a`.
A licença MIT e o aviso dos contribuidores estão em
[third_party/notices/switch2pc-MIT.txt](third_party/notices/switch2pc-MIT.txt).

A fase 11T adapta partes das regras de GPFIFO, MME e fence Switch do
Ryujinx, revisão `ed32cd6999f76d056f1bc48e438147f34fd6d3a2`.
A licença MIT está em
[third_party/notices/Ryujinx-MIT.txt](third_party/notices/Ryujinx-MIT.txt).

## Decodificação BC3 para o atlas 1W

`include/nce/maxwell_bc3.hpp` adapta o caminho escalar de
`Ryujinx.Graphics.Texture/BCnDecoder.cs` da árvore Ryubing usada pelo
harness local. A seleção do sampler por índice TIC e a redução da altura
GOB seguem `StateUpdater::UpdateSamplerPoolState`,
`TextureBindingsManager` e `SizeCalculator`. O journal, a associação de
leases e o upload Vulkan usam o runtime NS4. O aviso MIT do Ryujinx Team and
Contributors está em [third_party/notices/Ryujinx-MIT.txt](third_party/notices/Ryujinx-MIT.txt).

## Views de textura e staging Vulkan da 1X

`include/nce/maxwell_texture_view.hpp` segue a separação de formato e
seletores de canal de `Image/FormatTable.cs`, `TextureDescriptor.cs` e
`TextureComponent.cs` da mesma árvore Ryubing do harness local, sob MIT.
O runtime traduz os seletores para a view Vulkan e preserva o journal NS4.
O slot de staging síncrono em `src/vulkan_draw.cpp` adapta o princípio de
reuso após conclusão de `runtime/src/nvn/nvn_frames.cpp`, P5R MIT
`c1ac91102749e2335971aaad658b70f20270feab`. As filas e o restante do
gerenciamento NVN continuam nos componentes NS4 existentes.
