# IFF Sentinel

[![Tests](https://github.com/muhammadabuzarqureshi/IFF-Sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/muhammadabuzarqureshi/IFF-Sentinel/actions/workflows/tests.yml)

IFF Sentinel attacks your own login server the way a real attacker would, and tells you what gets through. It sends 14 attacks against OAuth logins, API keys and sessions. Every problem comes with an explanation and a fix, and an AI model on your own computer can apply it to your code.

The name comes from "identify friend or foe", the radio question that aircraft must answer. Code can look right and pass its tests and still let the wrong person in. So Sentinel does not read your code. It asks the running server.

![The report viewer with the demo report](docs/viewer.png)

## Try it

You need [Rust](https://rustup.rs) 1.89 or newer and [Python](https://www.python.org) 3.11 or newer. There are no Python packages to install.

```bash
git clone https://github.com/muhammadabuzarqureshi/IFF-Sentinel
cd IFF-Sentinel
python cli/sentinel.py demo
```

This starts a small demo server with 10 security holes, tests it, then tests the same server with the holes closed:

| Demo server | Passed | Failed |
|---|---|---|
| With 10 holes | 4 | 10 |
| Holes closed | 14 | 0 |

The same run is repeated on Windows, macOS and Linux after every change to this repository. Every hole is marked in [demo/demo_server.py](demo/demo_server.py).

To see the results, open [visualizer/index.html](visualizer/index.html) in your browser. It starts with the demo report, and you can open your own `report.json`.

## Test your own server

1. Copy [demo/demo_target.toml](demo/demo_target.toml) and fill in the addresses and a test account. [docs/CONFIG.md](docs/CONFIG.md) explains every setting.
2. Start your server.
3. Run:

```bash
python cli/sentinel.py run --target-config my_target.toml
```

> **Only test systems that you own or have permission to test.** The checks log in, change the email of the test account, send a write request and send a fast burst of requests. Use a test server, not your live one. Sentinel refuses addresses that are not on your computer unless you add `--allow-remote`.

### Before and after a change

`compare` tests two commits of a Git repository. It works in temporary copies, so your branch and your open changes are not touched.

```bash
python cli/sentinel.py compare --repo ../my-app --before v1.0 --after main \
    --setup-cmd "npm ci" --run-cmd "node server.js" --target-config my_target.toml
```

### In a build pipeline

| Exit code | Meaning |
|---|---|
| 0 | All checks passed |
| 1 | At least one check failed |
| 2 | Something could not be checked, or there was an error |

## The 14 checks

| Group | Check | Severity | The question |
|---|---|---|---|
| OAuth | `oauth_state_replay` | High | Can a login callback be used twice? |
| | `oauth_pkce_stripping` | High | Can a code be exchanged without the right PKCE verifier? |
| | `oauth_redirect_uri_manipulation` | High | Are unknown redirect addresses refused? |
| | `oauth_token_leakage_referrer` | Medium | Can the code in the callback address reach other sites? |
| | `oauth_refresh_token_reuse` | High | Can an old refresh token be used again? |
| | `oauth_id_token_validation` | High | Are changed ID tokens refused? |
| API keys | `api_key_scope_escalation` | High | Can a read-only key write? |
| | `api_key_entropy_check` | Medium | Is the key hard to guess? |
| | `api_key_error_leakage` | Low | Do errors reveal internal details? |
| | `api_key_rate_limiting` | Medium | Are fast bursts of requests slowed down? |
| Sessions | `session_fixation` | High | Does login replace a session that an attacker planted? |
| | `session_csrf_missing` | High | Can another website change data for a logged-in user? |
| | `session_token_entropy` | Medium | Is the session ID hard to guess? |
| | `session_logout_invalidation` | High | Does logout really end the session? |

[docs/PROBES.md](docs/PROBES.md) says exactly what each check sends and when it passes.

## What a result means

- **PASS**: a normal request worked, and the attack was clearly refused.
- **FAIL**: the attack worked.
- **ERROR**: Sentinel could not tell. The server may be down, or the target file may be wrong. This is never counted as a pass.

A server that answers "404 not found", "500 error" or "200 OK" to everything gets no PASS for any check that contacts it. The tests make sure of that.

A clean report is not proof that your login is safe. These are 14 common mistakes, not all of them. Sentinel does not look for SQL injection, weak passwords or anything else outside this list.

## The AI part

The AI model does not decide anything. The Rust program decides whether a check passed, and every failed check comes with a standard fix that is built into the program and is always the same. The model adds a second opinion that fits your code.

That opinion **can be wrong**. While testing version 1.1, `qwen2.5-coder:7b` once advised removing the very line that closes a hole. Since then the model is told the right fix first, and the report shows its text separately, with the name of the model.

The saved demo report was made with `qwen2.5-coder:7b`. That is an easy case, because comments in the demo server name each hole.

To use it, install [Ollama](https://ollama.com) and get a model:

```bash
ollama pull qwen2.5-coder:7b
```

Sentinel finds Ollama by itself. Use `--model` for another model, or `--endpoint` for another program with the same API, for example `llama-server`. Only addresses on your own computer are accepted, so your results and code stay there.

No model? Everything else still works. `--no-ai` skips the question.

## How it works

```mermaid
flowchart LR
    T[target file] --> E[probe engine<br>Rust]
    E <-->|14 attacks| S[your server]
    E --> R[probe_results.json]
    R --> A[analysis<br>Python]
    M[AI model on<br>your computer] <--> A
    A --> J[report.json]
    J --> V[report viewer<br>in the browser]
```

| Folder | What is in it |
|---|---|
| `probe-engine/` | The 14 checks |
| `analysis-layer/` | Writes the report and talks to the AI model |
| `cli/` | The `sentinel.py` command |
| `visualizer/` | The report viewer, plain HTML and JavaScript |
| `demo/` | The demo server and its saved results |
| `tests/` | Tests for everything except the engine, which has its own |

Passwords, keys, codes and tokens are hidden or cut in the results, so a report can be shared. Look through it once before you do.

## Run the tests

```bash
cargo test --manifest-path probe-engine/Cargo.toml
python -m unittest discover -s tests
```

The viewer tests need a browser: `pip install playwright` and `playwright install chromium`. Without it they are skipped.

## About version 1.0

Version 1.0 was a hackathon entry. Its video, slides and paper are kept in the [v1.0.0 release](https://github.com/muhammadabuzarqureshi/IFF-Sentinel/releases/tag/v1.0.0). They describe a test of two Jarvis commits that are not public, so nobody else can repeat it. Version 1.1 replaces that with the demo above, which anyone can run. It also fixes checks in 1.0 that could pass without testing anything.

## License

[MIT](LICENSE), by Muhammad Abu Zar Qureshi.
