# Build e execução

Este documento descreve apenas comandos e dependências que existem no
repositório. O build host é reproduzível com o código público. O build Android
do `ns4game` depende de dados e referências locais que **não** são distribuídos.

## Host (Linux)

Pré-requisitos:

- CMake 3.22 ou superior;
- compilador C++20 (GCC ou Clang);
- `ctest`;
- Python 3 para os scripts auxiliares.

Build e testes:

```bash
cmake -S nce-runtime -B nce-runtime/build/host
cmake --build nce-runtime/build/host -j"$(nproc)"
ctest --test-dir nce-runtime/build/host --output-on-failure
```

O checkpoint de 09/12/2026 passou 29/29 contratos host. Os artefatos ficam em
`nce-runtime/build/host/`, que é ignorado pelo Git.

## Android

### Ferramentas

- Android SDK com `platforms/android-37.0` e `build-tools/36.0.0`;
- JDK com `javac` e `keytool`; `apksigner` e `d8` vêm do build-tools;
- NDK `28.2.13676358`;
- `adb` para instalar e provisionar o dispositivo;
- dispositivo ARM64 (`arm64-v8a`), Android 8.0/API 26 ou superior.

O script usa `$HOME/Android/Sdk` por padrão. Variáveis aceitas:

```bash
export ANDROID_SDK_ROOT="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/28.2.13676358"
export NS4_BUILD_TOOLS=36.0.0
export NS4_ANDROID_PLATFORM=android-37.0
export NS4_GAME_BUILD_DIR="$PWD/nce-runtime/build/intermediate2a"
```

### Dependências locais não versionadas

O alvo `ns4game` do CMake inclui
`nce-runtime/references/p5r/android/wonder/importer/nxcrypto.cpp`, de uma árvore
de referência local ignorada. Sem esse arquivo, o build host continua
funcionando, mas o alvo Android não configura.

Para executar o jogo, o usuário precisa de uma cópia legítima do título e deve
manter os dados fora do Git, em `private/`:

- `private/extracted/exefs/` com os módulos e o NPDM;
- `private/original/prod.keys` e `private/original/title.keys`;
- `private/metadata/cnmt/Application_01006cf00cf60000.cnmt`;
- `private/package/` com o ticket e o NCA de programa;
- cache de shaders e artefatos suplementares usados por `stage-local.sh`.

Esses caminhos são ignorados pelo `.gitignore`. Não publique, anexe ou envie
esses arquivos para o GitHub, Releases, Issues ou artifacts de CI.

### Compilar

```bash
bash android/ns4game/build.sh
```

O script compila a biblioteca nativa com NDK, compila as classes Java, empacota
e assina um APK de desenvolvimento em
`nce-runtime/build/intermediate2a/ns4game.apk`. Ele também cria um keystore de
desenvolvimento local nesse diretório; ela não é uma chave de release e não deve
ser publicada.

Para instalar no dispositivo conectado:

```bash
bash android/ns4game/build.sh --install
```

O alvo é `arm64-v8a`, API mínima 26, com página de 16 KiB.

### Provisionar dados de teste

`android/ns4game/stage-local.sh` copia os módulos, chaves, ticket, CNMT e o NCA
para o armazenamento privado do aplicativo no dispositivo, via `adb`. O script
verifica o SHA-256 do NCA de programa antes de aceitar a cópia.

Ele exige dados legítimos fornecidos pelo usuário e um dispositivo autorizado.
Não execute esse script em dispositivo de terceiros e não versione os arquivos
transferidos.

## Limitações atuais

- O aplicativo é experimental e não jogável; o menu principal original não foi
  alcançado.
- O draw B197 falha com `MAXWELL_SHADER_PROFILE_MISS`.
- Não há promessa de 30 FPS, de jogabilidade ou de compatibilidade com versões
  diferentes do título.
- Builds de release, APK público e Git LFS não fazem parte desta publicação.
