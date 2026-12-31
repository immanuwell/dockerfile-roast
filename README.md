<p align="center">
  <a href="https://crates.io/crates/dockerfile-roast"><img src="https://img.shields.io/crates/v/dockerfile-roast.svg" alt="crates.io"></a>
  ・
  <a href="https://marketplace.visualstudio.com/items?itemName=ImmanuelTikhonov.droast"><img src="https://img.shields.io/badge/VSCode-007ACC?logo=visualstudiocode&amp;logoColor=white&amp;style=flat" alt="VS Code"></a>
  <br>
  <strong><a href="DOCS.md">docs</a></strong>
  ・
  <a href="https://ewry.net/droast-dockerfile-linter/">site</a>
  ・
  <a href="https://github.com/marketplace/actions/droast-dockerfile-linter">GH action</a>
  ・
  <a href="https://wasmer.io/immanuwell/droast">Wasmer</a>
  ・
  <a href="#comparison-with-other-tools">comparison</a>
  ・
  <a href="https://buymeacoffee.com/immanuwell">☕</a>
</p>

![](media/dockerfile-image.png)

![](media/screenshot-1.jpg)

![](media/screenshot-2.png)

![](media/screenshot-3.png)

# droast

[![crates.io](https://img.shields.io/crates/v/dockerfile-roast.svg)](https://crates.io/crates/dockerfile-roast)

a dockerfile linter that actually has opinions. it catches bad practices and tells you about them in the least diplomatic way possible.

think of it as code review from a senior dev who's seen too many prod incidents and has stopped being polite about it.

the span-aware parser understands heredocs, parser and escape directives, shell and JSON forms, BuildKit flags such as `RUN --mount`, Windows paths, and PowerShell — and reports malformed Dockerfile syntax as `DF071`.

## Build editor support from source

Build one local `droast` executable and use it across your editors. Start in a checkout of this repository with Rust and Cargo installed.

```bash
cargo install --path . --locked
droast --version
```

| Editor | From this checkout |
|---|---|
| VS Code, Cursor, Windsurf, VSCodium | Compile [`vscode-extension/`](vscode-extension/) and open it in an Extension Development Host or install a locally built VSIX. [Setup](DOCS.md#build-the-vs-code-extension-from-source) |
| Zed | Install [`editors/zed/`](editors/zed/) as a dev extension and enable `droast` for Dockerfiles. [Setup](DOCS.md#zed) |
| Neovim | Add [`nvim/`](nvim/) from the checkout to your runtime path. [Setup](DOCS.md#neovim) |
| Helix and other LSP clients | Start `droast lsp` over stdio for live Dockerfile diagnostics. [Setup](DOCS.md#helix-and-other-editors) |

You can review the [linter](src/linter.rs), [language server](src/lsp.rs), and editor code in the same checkout. The source installs use your local executable and work without a droast Marketplace or release download.

## VS Code extension

Install from the Marketplace to get inline diagnostics with a bundled binary.

![VS Code](https://img.shields.io/badge/VSCode-007ACC?logo=visualstudiocode&logoColor=white&style=flat)

**[droast — Dockerfile Linter](https://marketplace.visualstudio.com/items?itemName=ImmanuelTikhonov.droast)**

```bash
code --install-extension ImmanuelTikhonov.droast
```

For a local executable, see the [source build instructions](DOCS.md#build-the-vs-code-extension-from-source).

## neovim extension

Install the dependency-free Neovim plugin in one command; no plugin manager is
required:

```bash
curl -fsSL https://raw.githubusercontent.com/immanuwell/dockerfile-roast/main/scripts/install-neovim-extension.sh | sh
```

Or use the dedicated [droast.nvim](https://github.com/immanuwell/droast.nvim)
repository with your preferred plugin manager:

```lua
-- lazy.nvim:  { "immanuwell/droast.nvim" }
-- packer.nvim: use "immanuwell/droast.nvim"
-- mini.deps: MiniDeps.add({ source = "immanuwell/droast.nvim" })
```

It starts automatically with `droast` on `PATH`, lint-on-save, and native
diagnostics. Override defaults with `require("droast").setup({ args = { "--preset", "production" } })`.

## install

don't want to install anything? pick one:

<!-- droast:release-version:start -->

**Docker**:

```bash
docker run --rm \
  -v "$PWD:/workspace:ro" \
  -w /workspace \
  immanuwell/droast:1.12.0 \
  --no-roast .
```

replace `.` with `Dockerfile` to lint one file. The same image is also available from `ghcr.io/immanuwell/droast`.

**Web**: use the **[droast web linter](https://ewry.net/droast-dockerfile-linter/)**. it runs in your browser.

**Binary**: download your platform binary from the **[latest release](https://github.com/immanuwell/dockerfile-roast/releases/latest)**.

**one-liner** (macOS and Linux, detects Homebrew automatically):

```bash
curl -fsL ewry.net/droast/install.sh | sh
```

**Homebrew** (macOS and Linux):

```bash
brew install droast
```

**WinGet** (Windows x64):

```powershell
winget install --id immanuwell.droast --exact --source winget
```

**Scoop** (Windows):

```powershell
scoop bucket add droast https://github.com/immanuwell/scoop-droast
scoop install droast/droast
```

**Nix** (NixOS / nixpkgs):

```bash
nix profile install nixpkgs#droast
```

**aqua** ([aqua-registry](https://github.com/aquaproj/aqua-registry)):

```yaml
# aqua.yaml
packages:
  - name: immanuwell/dockerfile-roast@1.12.0
```

**Cargo** ([crates.io](https://crates.io/crates/dockerfile-roast), builds from source):

```bash
cargo install dockerfile-roast
```

Embedding droast in a Rust tool? See the [Rust library docs](DOCS.md#rust-library).

**Wasmer** ([Wasmer Registry](https://wasmer.io/immanuwell/droast), sandboxed WASI command):

```bash
wasmer run immanuwell/droast -- --check-dockerignore=false - < Dockerfile
```

To scan files or a repository, explicitly mount the directory into the sandbox:

```bash
wasmer run --volume "$PWD:/workspace" immanuwell/droast -- /workspace
```

**Editors**: choose a [source install](#build-editor-support-from-source), the [VS Code Marketplace extension](#vs-code-extension), or the [Neovim plugin installer](#neovim-extension).

**GitHub Actions**:

```yaml
- uses: immanuwell/dockerfile-roast@1.12.0
```

see the [GitHub Action section](#github-action) for inputs.

More commands, CI examples, and output formats: [docs](DOCS.md).

## usage

Need the Rust API instead of the CLI? See the [Rust library docs](DOCS.md#rust-library).

```bash
# the basics
droast Dockerfile

# recursively discover and lint an entire repository
droast .

# boring mode (no roasts, just facts)
droast --no-roast Dockerfile

# only care about real problems
droast --min-severity warning Dockerfile

# disagree with a rule? valid, we respect it
droast --skip DF001,DF012 Dockerfile

# ci-friendly output
droast --format github Dockerfile    # github actions annotations
droast --format json Dockerfile      # machine-readable
droast --format compact Dockerfile   # one line per finding
droast --format sarif Dockerfile     # SARIF 2.1.0 for GitHub Advanced Security / IDEs

# preview and apply deterministic fixes
droast fixes Dockerfile
droast --fix --dry-run --format diff Dockerfile
droast --fix Dockerfile
droast --fix DF076,DF079 Dockerfile

# inspect effective builds without Docker or Podman
droast invocations .
droast invocations --format json .
```

When given a directory—or no path at all—droast recursively discovers `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `*.dockerfile`, `Containerfile`, and `Containerfile.*`. It also reads Compose YAML and Docker Bake HCL/JSON files to find non-standard Dockerfile paths and their declared build contexts. In Podman mode, it additionally follows Quadlet `.build`/`.kube` units and local-image `*.kube.yaml` layouts. Repository ignore rules are respected, while hidden project directories such as `.devcontainer` remain discoverable.

For `DF033`, Docker mode uses the effective ignore file Docker would use: `<Dockerfile>.dockerignore` beside the Dockerfile takes precedence over `.dockerignore` at the build-context root. Podman mode instead prefers `.containerignore`, then falls back to `.dockerignore`. Select it with `--engine podman` or `[workflow] engine = "podman"`. Missing, empty, comment-only, and negation-only ignore files are reported; use `--check-ignorefile=false` to disable this context check.

## safe fixes

Fixing is opt-in. `--fix` currently changes only four mechanical findings:

| rule | deterministic change |
|---|---|
| `DF076` | Match instruction keywords to the file's first established upper- or lowercase convention |
| `DF078` | Lowercase literal `TCP` and `UDP` protocol suffixes in `EXPOSE` |
| `DF079` | Match the case-insensitive `AS` keyword to an unambiguously upper- or lowercase `FROM` |
| `DF083` | Remove the exact redundant `FROM --platform=$TARGETPLATFORM` flag |

Preview the exact patch before changing anything:

```bash
droast fixes Dockerfile
droast --fix --dry-run --format diff .
```

Apply every available safe fix, or select particular fixers:

```bash
droast --fix Dockerfile
droast --fix DF076,DF079 Dockerfile
```

Only reported findings are eligible, so configuration, `--only`, `--skip`, severity filtering, and inline suppressions are respected. Ambiguous casing and non-literal protocols are left unchanged. Files are hash-checked, edits must not overlap, and regular files are replaced atomically with their permissions preserved. Stdin, symlinks, and hard-linked files are deliberately not rewritten. After applying fixes, droast lints the updated files and bases its exit status on the findings that remain.

For tooling, `droast fixes --format json` and `droast --fix --dry-run --format json` emit the versioned fix protocol with applicability, stable fix ID and version, source hash, impact metadata, original text, replacement text, zero-based UTF-8 byte ranges, and one-based line/column positions. Normal JSON findings include matching fix objects, and SARIF findings include standard artifact replacements plus the complete protocol metadata. See [safe deterministic fixes](DOCS.md#safe-deterministic-fixes) for the complete contract and refusal behavior.

## effective build invocations

`droast invocations .` resolves each distinct local build declared directly, through Compose, or through Bake. It stays offline and daemonless while reporting Dockerfile and context paths, targets, arguments, platform matrices, named contexts, secret and SSH declarations, caches, exporters, attestations, and the effective ignore file.

```bash
droast invocations .
droast invocations --format json .
```

Values retain their definition and environment provenance. Missing substitutions remain explicitly `unresolved`; sensitive build arguments are `redacted` without retaining their value. Compose `.env` values have lower precedence than the process environment. Bake inheritance cycles and conflicting parent definitions are reported. The versioned JSON contract is [`schemas/droast-build-invocations-v1.schema.json`](schemas/droast-build-invocations-v1.schema.json).

## optional checks

by default, droast only uses static analysis and nothing leaves the machine. a few opt-in flags add network or subprocess checks:

**EOL detection** (`--check-eol`) queries [endoflife.date](https://endoflife.date) for each base image's version. if it's past its support window, you get a DF100 warning. covers node, python, go, alpine, ubuntu, debian, nginx, postgres, mysql, redis, openjdk, ruby, php, and perl.

```bash
droast --check-eol Dockerfile
```

**CVE scanning** (`--security`) runs a vulnerability scanner for each base image and reports DF101. results split by build stage vs. runtime stage, show how many CVEs are fixable, and cross-reference the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for actively exploited ones.

by default it uses [Trivy](https://aquasecurity.github.io/trivy/). switch to [Grype](https://github.com/anchore/grype) with `--security-backend grype`, or use `auto` to pick whichever is on PATH.

```bash
droast --security Dockerfile
droast --security --security-backend grype Dockerfile
droast --check-eol --security Dockerfile
```

**staleness check** (`--check-stale`) queries Docker Hub for each base image's last push date. fires DF102 if the image hasn't been updated in over 180 days, even if no CVEs are catalogued yet.

```bash
droast --check-stale Dockerfile
```

**digest freshness** (`--check-fresh-digest`) checks whether a pinned digest still matches the tag's current manifest. fires DF103 if it has drifted, meaning you're pinned to an old build while the upstream tag has moved on.

```bash
droast --check-fresh-digest Dockerfile
```

**signature verification** (`--verify-signatures`) runs `cosign verify` on each base image. fires DF104 if no Sigstore signature is found. silently skipped if cosign isn't on your PATH.

```bash
droast --verify-signatures Dockerfile
```

see [optional checks](DOCS.md#optional-checks) for details on all five.

## image recommendations

`droast recommend` looks at each base image in your Dockerfile and suggests lighter or more secure variants. it notes which alternatives work with the stage's actual contents: Alpine gets flagged if the stage uses apt-get, distroless gets flagged if there are `RUN` instructions.

```bash
droast recommend Dockerfile
```

see [droast recommend](DOCS.md#droast-recommend) in the docs.

## configuration

droast works out of the box with zero configuration. for teams that want to commit project-level defaults, drop a `droast.toml` (or `.droast.toml`) in the repo root:

```toml
# droast.toml or .droast.toml — all fields optional
preset       = "production"       # minimal | security | performance | production | strict
skip         = ["DF012", "DF022"]
min-severity = "warning"
fail-on      = "warning"          # optional: make warnings fail CI
no-roast     = true

[severity-overrides]
DF020 = "error"

[shellcheck]
mode = "auto" # off (default) | auto | required
exclude = ["SC2086"]

[workflow]
engine = "podman" # docker (default) | podman
```

droast searches for `droast.toml` or `.droast.toml` starting from the current directory, walking up to the nearest `.git` root. the nearest directory wins; when both names exist side by side, `droast.toml` wins. CLI flags always take precedence over the file — the file just sets the defaults so you don't repeat yourself.

When ShellCheck is installed, `mode = "auto"` also analyzes shell-form `RUN` instructions and script heredocs, reporting native `SC####` IDs with Dockerfile source locations. The default is `off`; `required` makes a missing or failed ShellCheck executable an `SC0000` error. You can also select the mode for one invocation with `--shellcheck auto`.

To keep lint configuration elsewhere, pass its path explicitly:

```bash
droast --config .lint/droast.toml Dockerfile
```

Shared TOML files are also supported: place the same settings under
`[tool.droast]` (for example in `pyproject.toml`) and pass that file to
`--config`.

To migrate a Hadolint policy, generate an equivalent `droast.toml` from its YAML configuration:

```bash
droast init --from-hadolint .hadolint.yaml
```

Compatible settings and Hadolint `DL` rule aliases are imported; Droast reports every setting or rule that has no equivalent so the migration stays reviewable.

Or replace a Hadolint invocation directly, without converting configuration:

```bash
droast --hadolint-compatible Dockerfile
```

Compatibility mode discovers `.hadolint.yaml`/`.hadolint.yml`, accepts Hadolint's common configuration environment variables and flags, understands Hadolint inline ignore pragmas, and supports `tty`, `json`, `checkstyle`, `codeclimate`, `gitlab_codeclimate`, `gnu`, `codacy`, `sonarqube`, `sarif`, and `junit` output. Equivalent checks report their original `DL####` identity. Broader checks retain their `DF####` identity, and configured rules or settings that are unmatched or behaviorally different are reported on stderr. Run `droast --hadolint-compatible --hadolint-compatibility-report` for the complete mapping matrix.

Larger teams can add path-specific overrides, rule categories, inherited organization policy, registry and base-image allowlists, required OCI labels, and governed inline suppressions with mandatory reasons and expiration dates:

```dockerfile
# droast ignore=DF001 reason="PLAT-142 migration" expires=2026-09-30
FROM alpine:latest
```

See the **[complete configuration guide](DOCS.md#configuration)** and the copy-paste [`examples/droast-enterprise.toml`](examples/droast-enterprise.toml). None of these controls are required; zero-config behavior stays unchanged.

## custom messages

Optional message overrides add team guidance, migration links, or your own tone to terminal output. They do not change rules, exit codes, or JSON/SARIF/GitHub output.

```bash
# personal overrides in your OS config directory
droast messages init

# reviewed, shared overrides for this repository
droast messages init --project
```

Edit the generated YAML, then run droast again. It reads the file every time. See [custom messages](DOCS.md#custom-messages) for layering, examples, placeholders, and validation.

## github action

add droast to any repo in 5 lines:

```yaml
- uses: immanuwell/dockerfile-roast@1.12.0
```

full example (`.github/workflows/lint.yml`):

```yaml
name: Lint Dockerfiles

on: [push, pull_request]

jobs:
  droast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: immanuwell/dockerfile-roast@1.12.0
```

findings show up as inline annotations on the PR diff. no configuration required.

available inputs (all optional):

| input | default | description |
|-------|---------|-------------|
| `files` | `Dockerfile` | file(s) or glob to lint |
| `min-severity` | config or `info` | `info`, `warning`, or `error` |
| `fail-on` | config or `error` | Fail on `info`, `warning`, or `error` findings |
| `preset` | — | `minimal`, `security`, `performance`, `production`, or `strict` |
| `category` | — | comma-separated rule categories to run |
| `skip-category` | — | comma-separated rule categories to skip |
| `skip` | — | comma-separated rule IDs to ignore |
| `no-roast` | `false` | technical output only, no jokes |
| `no-fail` | `false` | advisory mode — never blocks the build |
| `baseline` | — | repository path to a baseline JSON file |
| `only-new` | `false` | report only findings not present in `baseline` |
| `engine` | config or `docker` | build-context conventions: `docker` or `podman` |
| `image-tag` | `latest` | pin to a specific droast release, e.g. `1.12.0` |

example with options:

```yaml
- uses: immanuwell/dockerfile-roast@1.12.0
  with:
    files: '**/Dockerfile'
    preset: production
    skip: DF012,DF022
    no-fail: true        # report findings but don't block the PR
    baseline: .droast-baseline.json
    only-new: true       # hide accepted findings; requires baseline
```

## pre-commit

roast Dockerfiles before they even reach CI, via [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/immanuwell/dockerfile-roast
  rev: 1.12.0
  hooks:
    - id: droast
```

the hook runs on `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `*.dockerfile`, `Containerfile`, and `Containerfile.*`, while excluding Dockerfile-specific `.dockerignore` files. pass flags through `args` as usual:

```yaml
    - id: droast
      args: [--min-severity, warning, --skip, DF012]
```

<!-- droast:release-version:end -->

## docker

pull from Docker Hub (or use the identical GHCR image) and use immediately, no install needed:

```bash
# lint a Dockerfile in the current directory
docker run --rm -v "$(pwd)/Dockerfile":/Dockerfile immanuwell/droast /Dockerfile

# lint any file, anywhere
docker run --rm -v /path/to/your/Dockerfile:/Dockerfile immanuwell/droast /Dockerfile

# pass flags as usual
docker run --rm -v "$(pwd)/Dockerfile":/Dockerfile immanuwell/droast \
    --no-roast --min-severity warning /Dockerfile
```

or build locally from source:

```bash
docker build -t droast .
docker run --rm -v "$(pwd)/Dockerfile":/Dockerfile droast /Dockerfile
```

the image is published automatically to Docker Hub as `immanuwell/droast` and to GHCR as `ghcr.io/immanuwell/droast` on every release tag. Both registries receive the same version, major/minor, and `latest` tags.

## podman

the same OCI image works with rootless Podman. Mount the repository with `:Z` on SELinux hosts so Podman can relabel it for the container:

```bash
podman run --rm \
    -v "$PWD:/workspace:Z" \
    -w /workspace \
    ghcr.io/immanuwell/droast \
    --engine podman .
```

`--engine podman` makes `DF033` follow Podman’s `.containerignore`-before-`.dockerignore` precedence; it does not require a Podman daemon or change Dockerfile parsing. Persist that workflow for a repository with:

```toml
[workflow]
engine = "podman"
```

Podman preprocesses `Containerfile.in` with CPP. Droast reports `DF075` as an informational reminder to lint the generated Containerfile as part of that build workflow.

## wasmer

droast is also published as a WASI package in the [Wasmer Registry](https://wasmer.io/immanuwell/droast). It uses the same CLI and rule engine as the native binary.

Lint through stdin without granting filesystem access:

```bash
wasmer run immanuwell/droast -- \
    --check-dockerignore=false --format compact - < Dockerfile
```

Lint a mounted repository:

```bash
wasmer run --volume "$PWD:/workspace" immanuwell/droast -- /workspace
```

Wasmer denies host filesystem access unless a directory is mounted. If the repository uses configuration, pass its mounted path explicitly after the `--` separator, for example `--config /workspace/droast.toml` (or `/workspace/.droast.toml`).

## shell completions

add this once, never mistype `--min-severity` again:

```bash
# bash — add to .bashrc
source <(droast completion bash)

# zsh — add to .zshrc
droast completion zsh > ~/.zfunc/_droast

# fish — add to config.fish
droast completion fish | source
```

## what it catches

<p data-droast-rule-count>102 rules, ngl thats a lot. run <code>droast --list-rules</code> for the full breakdown.</p>

<!-- BEGIN RULES -->
<details>
<summary data-droast-rule-count>all 102 rules</summary>

```

  Available Rules

  ID       SEVERITY CATEGORIES                         DESCRIPTION
  ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  DF001    WARN     correctness,reproducibility        Use specific base image tags instead of 'latest'
  DF002    ERROR    security                           Do not run as root
  DF011    INFO     performance                        Use multi-stage builds to reduce image size
  DF013    ERROR    security                           Avoid hardcoded credentials in RUN commands
  DF014    ERROR    security                           Avoid hardcoding passwords or tokens in ARG/ENV
  DF020    INFO     security                           Set explicit non-root USER
  DF003    INFO     performance                        Combine RUN commands to reduce layers
  DF004    WARN     performance                        Clean apt/apk cache before it reaches the final image
  DF005    INFO     correctness,reproducibility        Pin package versions for reproducibility
  DF006    WARN     maintainability,performance        Avoid ADD for local files; prefer COPY
  DF007    WARN     performance                        Do not copy the entire build context (COPY . .)
  DF008    INFO     maintainability,performance        Use WORKDIR instead of inline cd commands
  DF009    WARN     correctness,maintainability        Use absolute paths in WORKDIR
  DF010    WARN     security                           Avoid using sudo inside containers
  DF012    INFO     maintainability,reliability        Set HEALTHCHECK for long-running services
  DF017    WARN     maintainability,reliability        Use ENTRYPOINT with CMD for flexible images
  DF018    WARN     correctness,reliability            Avoid using shell form for ENTRYPOINT
  DF019    WARN     correctness,maintainability        Do not use deprecated MAINTAINER; use LABEL instead
  DF022    INFO     maintainability,reliability        Specify EXPOSE for documented ports
  DF023    INFO     correctness,maintainability        Name intermediate stages instead of relying on numeric indexes
  DF024    WARN     correctness,reproducibility        Avoid using :latest in FROM even with aliases
  DF025    WARN     correctness,reliability            Use JSON array syntax for CMD/ENTRYPOINT
  DF026    WARN     maintainability,performance        Avoid broad local COPY to the filesystem root
  DF030    INFO     performance                        Avoid using pip without --no-cache-dir
  DF031    INFO     performance                        Avoid npm install without ci/--production for prod images
  DF032    INFO     maintainability,reliability        Set PYTHONDONTWRITEBYTECODE and PYTHONUNBUFFERED for Python images
  DF033    INFO     performance,security               Use an effective .dockerignore for each build context
  DF034    ERROR    security                           Avoid persistent world-writable chmod modes
  DF035    INFO     maintainability,reliability        Avoid using curl without --fail flags
  DF036    INFO     maintainability,reliability        Avoid Dockerfile with no CMD or ENTRYPOINT
  DF015    ERROR    correctness,reliability            Avoid using apt-get without -y flag
  DF016    INFO     performance                        Use --no-install-recommends with apt-get
  DF021    ERROR    security,supply-chain              Avoid executing unverified remote scripts
  DF027    ERROR    correctness,reliability            Do not use yum or dnf without -y flag
  DF028    WARN     performance                        Cache-bust apt-get update
  DF029    WARN     performance                        Avoid apk add without --no-cache
  DF037    ERROR    correctness,maintainability        Dockerfile must begin with FROM, ARG, or a comment
  DF038    WARN     correctness,maintainability        Multiple CMD instructions — only the last one takes effect
  DF039    ERROR    correctness,reliability            Multiple ENTRYPOINT instructions — only the last one takes effect
  DF040    ERROR    correctness,reliability            EXPOSE port must be in valid range 0-65535
  DF041    ERROR    correctness,reliability            Multiple HEALTHCHECK instructions — only the last one applies
  DF042    ERROR    correctness,reproducibility        FROM stage aliases must be unique
  DF043    WARN     correctness,maintainability        zypper install without non-interactive flag
  DF044    WARN     correctness,maintainability        Avoid zypper dist-upgrade in Dockerfiles
  DF045    INFO     performance                        Run zypper clean after zypper install
  DF046    WARN     performance                        Run dnf clean all after dnf install
  DF047    WARN     performance                        Run yum clean all after yum install
  DF048    ERROR    correctness,reliability            COPY with multiple sources requires destination to end with /
  DF049    INFO     correctness,reliability            Review unresolved COPY --from references resembling stage aliases
  DF050    ERROR    correctness,reliability            COPY --from cannot reference the current stage
  DF051    WARN     reproducibility,supply-chain       Pin versions in pip install
  DF052    INFO     reproducibility,supply-chain       Pin versions in apk add
  DF053    WARN     reproducibility,supply-chain       Pin versions in gem install
  DF054    WARN     reproducibility,supply-chain       Pin versions in go install with @version
  DF055    INFO     performance                        Run yarn cache clean after yarn install
  DF056    INFO     maintainability,performance        Use wget --progress=dot:giga to avoid bloated build logs
  DF057    WARN     reliability,security               Set -o pipefail before RUN commands that use pipes
  DF058    INFO     maintainability,performance        Use either wget or curl consistently, not both
  DF059    WARN     correctness,maintainability        Use apt-get or apt-cache instead of apt in scripts
  DF060    INFO     maintainability,reliability        Avoid running pointless interactive commands inside containers
  DF061    INFO     correctness,maintainability        Do not use --platform in FROM unless required
  DF062    INFO     correctness,reproducibility        ENV references may use inherited values
  DF063    WARN     correctness,maintainability        COPY to relative destination requires WORKDIR to be set first
  DF064    WARN     performance                        Use useradd -l with explicitly high UIDs
  DF065    WARN     reproducibility,supply-chain       Enforce configured approved registries
  DF066    WARN     reliability,security               Bash-specific syntax used without a SHELL instruction
  DF067    INFO     maintainability,performance        Reserved: archive extraction policy is context-dependent
  DF068    ERROR    correctness,reliability            FROM, ONBUILD, and MAINTAINER are forbidden as ONBUILD triggers
  DF069    WARN     correctness,reproducibility        Avoid apt-get upgrade / dist-upgrade — makes builds non-reproducible
  DF070    WARN     performance                        Avoid broad COPY before package install — invalidates Docker layer cache
  DF071    ERROR    correctness,reliability            Dockerfile syntax must be valid
  DF072    ERROR    correctness,security               Suppression directives must satisfy policy
  DF073    ERROR    reproducibility,supply-chain       Base images must satisfy the approved image policy
  DF074    ERROR    correctness,security               Image labels must satisfy the configured schema
  DF075    INFO     correctness,reliability            Containerfile.in must be linted after Podman CPP preprocessing
  DF076    WARN     correctness,reliability            Use a consistent casing style for Dockerfile instructions
  DF077    ERROR    correctness,reliability            Do not COPY or ADD files excluded from the build context
  DF078    WARN     correctness,reliability            Use lowercase protocol names in EXPOSE
  DF079    WARN     correctness,reliability            Match AS casing to FROM in multi-stage builds
  DF082    INFO     correctness,reliability            Use key=value syntax for ENV and LABEL
  DF083    WARN     correctness,reproducibility        Do not set FROM --platform to the default target platform
  DF084    WARN     correctness,reliability            Avoid reserved Dockerfile stage names
  DF085    WARN     correctness,reliability            Use lowercase multi-stage build names
  DF086    ERROR    correctness,reliability            Declare ARG variables used by FROM before the first FROM
  DF087    ERROR    correctness,reliability            Declare Dockerfile variables before using them
  DF088    ERROR    correctness,reliability            Use valid characters in LABEL keys
  DF089    WARN     correctness,reliability            Do not copy an entire filesystem from another stage
  DF090    WARN     correctness,reliability            Use SHELL instead of replacing /bin/sh
  DF091    WARN     correctness,reliability            Avoid Hadolint ignore comments
  DF092    ERROR    security                           Do not COPY sensitive files into the image
  DF093    ERROR    correctness                        Package manager does not match the base image OS family
  DF094    INFO     reproducibility,supply-chain       FROM uses a mutable tag without a digest
  DF095    WARN     performance,security               Build tools installed in the runtime/final stage
  DF096    WARN     security                           Sensitive file patterns missing from .dockerignore
  DF097    WARN     reproducibility,supply-chain       FROM resolves through build arguments — base image can be overridden at build time
  DF098    INFO     performance,security               Static binary in a heavy OS runtime stage — consider FROM scratch or distroless
  DF099    INFO     security                           EXPOSE uses a privileged port (< 1024)
  DF100    WARN     security,supply-chain              Base image is end-of-life
  DF101    WARN     security,supply-chain              Security scanner found vulnerabilities in a base image
  DF102    WARN     security,supply-chain              Base image not updated on Docker Hub in over 180 days
  DF103    WARN     security,supply-chain              Digest-pinned image no longer matches the current registry digest
  DF104    WARN     security,supply-chain              Base image has no verifiable cosign signature

  Use --skip DF001,DF002 to suppress specific rules.
  Use --min-severity warning to hide INFO findings.
```

</details>
<!-- END RULES -->

the greatest hits:

| rule | crime |
|------|-------|
| DF001 | `FROM ubuntu:latest` — pick an actual tag |
| DF002 | running explicitly as root |
| DF004 | apt cache left in the image (you made a trash can) |
| DF011 | shipping the entire build toolchain to prod |
| DF013 | hardcoded credentials in RUN commands |
| DF021 | `curl \| sh` — no. |
| DF028 | split `apt-get update` + install in separate RUN layers |
| DF034 | `chmod 777` somewhere in there |
| DF037 | instruction before FROM (invalid Dockerfile) |
| DF039 | multiple ENTRYPOINT instructions |
| DF046 | dnf install without cache cleanup |
| DF051 | pip install without version pins |
| DF057 | pipe in RUN without `set -o pipefail` |
| DF059 | `apt` used instead of `apt-get` in scripts |
| DF063 | COPY to relative path with no WORKDIR set |
| DF092 | COPY of .env or private keys directly into the image |
| DF093 | apt-get on alpine (or apk on ubuntu) |
| DF094 | base image tag with no digest pin |
| DF095 | gcc/make installed in the final stage |
| DF096 | .dockerignore missing coverage for .env or *.pem files |
| DF100 | base image past its end-of-life date |

rule categories: base images · security · supply-chain · package managers · layer hygiene · instruction quality · service quality · python/node specifics

## exit codes

`0` = no findings at the configured failure level (or `--no-fail`), `1` = blocking findings found.

`--no-fail` is useful for advisory CI runs where you want the output but dont want to block the build yet.

## license

MIT. enjoy) [☕](https://buymeacoffee.com/immanuwell)

## comparison with other tools

![droast and Hadolint scan-time and binary-size comparison](media/comparison.svg)

<details>
<summary>benchmark methodology and detailed results</summary>

The comparison used droast 1.4.4 and Hadolint 2.14.0 on Ubuntu 24.04.4 LTS x86-64.

Both tools scanned the same lexically sorted set of 321 real-world Dockerfiles containing 49,563 lines. Each tool received three untimed warm-up scans followed by 10 measured scans. Runs were interleaved, and the execution order was reversed on every iteration to reduce ordering bias. One process invocation scanned the entire corpus, configuration was neutralized, and SARIF serialization was included in the elapsed time.

| metric | droast | Hadolint |
|---|---:|---:|
| median full-corpus scan | 984.5 ms | 3,844 ms |
| p95 full-corpus scan | 1,085 ms | 4,615 ms |
| files per second | 326.1 | 83.5 |
| lines per second | 50,343 | 12,894 |
| Linux x86-64 binary | 7.51 MB | 54.73 MB |

The benchmark measures execution speed and binary size, not detection quality. Finding totals are not directly comparable because the tools have different rule sets, severities, shell-analysis coverage, and parser behavior.

</details>

---

If droast is useful to you, [buy me a coffee](https://buymeacoffee.com/immanuwell).

you can also give droast a ⭐️!
