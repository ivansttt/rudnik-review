# rudnik-review

One formatter and one review for every language you write, inside the agent you already use. For the same with pictures, open
[guide.html](guide.html) from your clone in a browser.

Agents write code fast, and fast code leaves small defects behind: an `eval` on user input, a secret in a test, an import nobody
uses. rudnik-review formats what you change and stops a change that adds a new defect: when the agent finishes, when you commit,
and on the pull request. Code that was there before never blocks you, so it does not nag about the past.

```mermaid
flowchart LR
  you[You and your agent change code] --> fmt[The change is formatted]
  fmt --> finish[The agent finishes] & commit[You commit] & pr[The pull request]
  finish & commit & pr --> check{Anything new and wrong?}
  check -- "no: old code passes" --> on[Your change goes on]
  check -- "a new defect" --> back[It goes back to whoever can mend it]
```
The same check stands at three doors, and only something new you brought is ever sent back.

## Install, once a machine
You need git and uv (https://docs.astral.sh/uv). macOS, Linux and Windows, less the analysers its Needs exclude.

    uv tool install git+https://github.com/ivansttt/rudnik-review

With ssh keys: `git+ssh://git@github.com/ivansttt/rudnik-review`.

## Set up a repository, once a clone

    rudnik-review init           # wires what it finds here: Cursor, Claude Code, Codex, JetBrains, and git's commit
    rudnik-review init github    # the pull request's check, once a repository
    rudnik-review                # sets up the tools this repository's languages need, then checks

Commit the files `init` wrote. The first of you also runs `rudnik-review fmt --all` and commits that alone, so a formatter rewrites
whole files once and not inside your changes. Claude Code: accept the rudnik-review plugin it offers (`init claude` where `init`
saw none). Codex: open `/hooks` once and trust the hook `init` installed, and again after it changes.

```mermaid
flowchart LR
  a[You have git and uv] --> b["uv tool install ..."] --> c[init] --> d["init github, once a repository"]
  d --> e[rudnik-review] --> f["fmt --all, once"] --> g[Commit] --> h[Work as before]
```
Ten minutes, once, with each language's Needs below in place: after that you work as you always did.

## What happens then
- Cursor, Claude Code, Codex: the agent's change is formatted when it finishes, and it cannot finish while the change holds a
  new error. It gets the finding back and mends it.
- JetBrains: files are formatted when you save. Junie has `check` and `explain` as tools and is told to run them. For AI
  Assistant, paste the one line `init` printed into its MCP settings.
- `git commit` is refused while what you staged holds a new error.
- The pull request's `rudnik-review` check fails on one, and shows each finding on its line.

Say you ask the agent for a calculator endpoint and it writes `return eval(expression)`. When it tries to finish, it gets back:

    error api/calc.py:12 ruff S307: Use of possibly insecure function; consider using `ast.literal_eval` 7c2e…

and it does not stop there: it parses the expression instead, the check runs again and is quiet, and the agent finishes. The
unused import two lines up is reported as a warning, which you may mend or leave. The code at the end of the line is the finding's
fingerprint (shortened here).

## By hand

    rudnik-review                        # what this branch adds, the tools it needs set up first: an error stops you
    rudnik-review fmt                    # format the files you changed
    rudnik-review check --format sarif   # .rudnik/review.sarif, which a JetBrains IDE opens
    rudnik-review update                 # the next release and its tools

A finding you are sure is wrong: do not work around it. Answer `NOTE-WRONG: <fingerprint>: <why>` in the agent's reply. A note of your own models (`--local`, below) you answer so in a commit message is no longer listed, and is remembered in .rudnik/wrong.json: a later note like three you dismissed in this repository is not listed either.

## What one check does

```mermaid
flowchart LR
  files[The files your branch changed] --> fmt[Each language's formatter]
  fmt --> tools[The analysers: only what is new against the branch it merges into]
  tools --> model[When an agent finishes: a model of another vendor reads the diff]
  model --> out{an error, a warning or an info}
```
Your changed files, formatted, then read by the analysers and, when an agent finishes or on `check --llm`, by a model of another
vendor than the change's; never on a commit, the pull request or a bare `rudnik-review`. It uses the CLI you are signed in to
(Codex or Claude Code), never a key from us: with none, it is skipped and says so once.

A team that accepts hosted models can list a panel of readers in `~/.config/rudnik-review/review.toml` instead. Opt-in only: every
reader is sent the diff and reads the change's tree (the commit's or, with `--staged`, the index's files, in a temporary folder) through
its CLI, so code leaves the box; the local pair below is the default and the only way it stays. Each reader reviews at once and may take
up to 30 minutes. A spot `agree` readers name, in the same file within 10 lines, goes to the verifier with its file, and blocks when it
confirms; the rest are dropped and counted. On 100 real commits, 50 bugs and 50 clean, three of 11 readers agreeing and then GPT-6 Astra
caught 43 of the 50 bugs at 85% precision (21 of 25 at 89% on the half held back), where one reader alone peaked at 44%; a review cost
about $0.14 in metered calls and took about 12 minutes, 25 at worst. With a `[judge]`, a spot `sure` (5) readers or more name still
goes to the verifier, and those `agree` to `sure - 1` name go to the judge, one strict request for the whole change holding those spots,
their files and the diff; a spot it confirms blocks too. Astra for the sure spots and an Opus judge for the rest caught 41 of the 50
at 95% (20 of 25 at 93% on the half held back), about one judge call in two reviews, 45 seconds, no new real cost. The verifier and the
judge must each be another vendor's than the change's author:

    agree = 2
    sure = 5
    [[readers]]
    provider = "anthropic-compatible"
    model = "M"
    cli = ["sh", "-c", "ANTHROPIC_BASE_URL=https://vendor.example/anthropic ANTHROPIC_AUTH_TOKEN=$KEY exec claude -p --model M --tools Read,Grep,Glob"]
    [[readers]]
    provider = "openai"
    model = "codex"
    cli = ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "-"]
    [[readers]]
    provider = "mistral"
    model = "mistral-large"
    key_env = "MISTRAL_API_KEY"
    url = "https://api.mistral.ai/v1"
    [verifier]
    provider = "openai"
    model = "gpt-6-astra"
    key_env = "OPENAI_API_KEY"
    [judge]
    provider = "anthropic"
    model = "claude-opus"
    cli = ["claude", "-p", "--model", "opus", "--tools", ""]

Your own models, on any server speaking OpenAI's chat API (omlx, llama.cpp's, LM Studio, ollama), review each changed file freely and ask each learnt rule of the hunks it applies to, at no cost a call; a claim is kept when a thinking model traces it real (a Java claim it asks straight, yes or no), and what they find is a note worth a look that never blocks, but for the pair's claims both its models weigh real (below). Serve two, gemma-4-31B-it and Qwen3.8-27B: about 35 GB of weights at 4 bit, about 40 GB with their cache. Each reviews each file and Qwen3.8 traces; they found 73 of 85 real bugs at about two thirds precision, where qwen3-coder-next alone found 59:

    ollama pull hf.co/unsloth/gemma-4-31B-it-GGUF:Q4_K_M
    ollama pull hf.co/unsloth/Qwen3.8-27B-GGUF:UD-Q4_K_M
    rudnik-review check --local http://localhost:11434/v1   # or RUDNIK_REVIEW_LOCAL

A claim Qwen3.8 weighs real is asked of gemma too, and blocks (exit 1) when gemma weighs it real as well, each at its cut: the weight its model gives the 41st of the 99 claims of a pack the package holds (review/pack.jsonl, from open-source repositories) that it weighs most real, so a server, model or quantisation that weighs lower moves its cut with it. The pack is weighed once a model and server, two requests a claim, and kept in ~/.cache/rudnik-review. On 41 new bugs that tier was 29 of 29 right and held 17 of them on a GPU server's FP8 models; on a Mac's 4-bit models, which weigh about 1.4 nats lower, the GPU server's cuts as weights held 6 of the bugs (12 of 12 right), and in a replay of the same claims the pack's cuts held 19 at 31 of 31 where those weights held 10. Where the server also lists the pair's trained verifiers, LoRA adapters served as profiles of the two models (on omlx `qwen3.8-27b:v9i-q38` and `gemma-4-31B-it-MLX-4bit:v9i-g31`), they decide which Python and Java claims are kept, in Qwen3.8's place: on 180 new bugs on a Mac the notes were 79% right for Python and 76% for Java where Qwen3.8's were 69% and 65%, and caught 49 and 46 of 60 bugs where it caught 47 and 44; C# is as before. Each claim is two short asks, about 3.4 and 4.4 seconds on an idle Mac, about 9 seconds more a change, and a model and its profile are asked one at a time. On omlx, mlx-community/gemma-4-31b-it-4bit and mlx-community/Qwen3.8-27B-4bit; any name the server gives them will do (`google/gemma-4-31B-it`, `Qwen3.8-27B-FP8`). With less memory, serve one model; it is used alone, the server's first. `#MODEL` names one, comma-separated several, and `--local-verifier` the one that traces. Go's is off (its claims were right about half the time); `git config rudnik-review.free go` turns it on:

    rudnik-review check --local http://localhost:11434/v1#qwen2.5-coder:14b --local-verifier http://localhost:11434/v1#qwen3.5:9b   # or RUDNIK_REVIEW_LOCAL_VERIFIER; none: --local's

## Languages
| Language               | Formatter          | Analysers                                                                       | Needs                                                                                      |
|------------------------|--------------------|---------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------|
| Python                 | ruff format        | **ruff**, **basedpyright**, pylint, vulture                                     |                                                                                            |
| JavaScript, TypeScript | biome format       | **biome**                                                                       |                                                                                            |
| Go                     | gofmt              | **golangci-lint**                                                               | Go's toolchain                                                                             |
| Rust                   | cargo fmt          | none                                                                            | cargo                                                                                      |
| Java                   | google-java-format | pmd, cpd, **error-prone**, spotbugs, infer                                      | a JDK, mvn or gradle; not Windows: error-prone, spotbugs; infer: Linux x86_64, macOS arm64 |
| Kotlin                 | ktlint             | ktlint                                                                          | Java; not Windows                                                                          |
| C#                     | dotnet format      | **roslyn**                                                                      | a dotnet SDK, jq, python3; not Windows                                                     |
| C, C++                 | clang-format       | none                                                                            |                                                                                            |
| Swift                  | swift format       | none                                                                            | Swift's toolchain                                                                          |
| Shell                  | shfmt              | **shellcheck**                                                                  |                                                                                            |
| SQL                    | sqlfluff format    | sqlfluff, squawk (PostgreSQL migrations)                                        |                                                                                            |
| YAML                   | yamlfmt            | actionlint (GitHub workflows)                                                   |                                                                                            |
| TOML                   | taplo              | none                                                                            |                                                                                            |
| Terraform              | terraform fmt      | tflint                                                                          | terraform                                                                                  |
| Dockerfile             | none               | hadolint                                                                        |                                                                                            |
| GDScript               | none               | gdlint, godot (Godot's own warnings)                                            | Godot, for its warnings                                                                    |
| every file             |                    | **gitleaks**, **trufflehog** (secrets), osv-scanner, **trivy**, semgrep, lizard | not Windows: trufflehog, trivy                                                             |

An analyser in bold stops a change on the rules no reader disputes (an `eval`, a secret); the rest only warn. Markdown is left as you wrote it.

## When something is off
- `not installed: ...`: run `rudnik-review setup`. One `(no build for ...)` setup cannot install here: the check goes on without it.
- Finished work is refused for code you pushed earlier: the check compares with the default branch, as the pull request does.
  In a clone made without `git clone`: `git remote set-head origin --auto`.
- The pull request cannot find the action: the owner allows it under this repository's Settings, Actions, General, Access. A
  repository of another owner needs a token; ask the owner.
- yamlfmt removed your blank lines: commit a `.yamlfmt` holding `formatter:` and, under it, `retain_line_breaks: true`.
- `update` fails on Windows: run `uv tool upgrade rudnik-review`, then `rudnik-review setup`.
