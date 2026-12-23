# Arkheia MCP Server — Fabrication Detection for AI Agents

Screens model responses for signs of fabrication.

Coverage and accuracy vary by model and are improving. Every result says whether it could be assessed: a result we could not assess comes back `NOT_ASSESSED` with a reason, and is never shown as a clean LOW.

Free for now, with a fair-use monthly allowance. No credit card.

## Prerequisites

```
Requires:
  - Node 20+
```

The npm package is a Node program and needs no Python.

## Install

```bash
npm install -g @arkheia/mcp-server
```

Get a free key at https://app.arkheia.ai/signup. New keys need email confirmation: we email a link to the address you gave, and the key works once you open the link and press Confirm.

Then set your key:

```bash
export ARKHEIA_API_KEY="ak_live_..."
```

## Register with your CLI

Each AI CLI has a slightly different `mcp add` command. Use the one that matches your tool. All assume you've installed globally with `npm install -g`.

### Claude Code

```bash
claude mcp add arkheia -s user \
  -e ARKHEIA_API_KEY="$ARKHEIA_API_KEY" \
  -- mcp-server
```

Config lands in: `~/.claude.json` under `mcpServers.arkheia`

### Codex

```bash
codex mcp add arkheia \
  --env ARKHEIA_API_KEY="$ARKHEIA_API_KEY" \
  -- mcp-server
```

Config lands in: `~/.codex/config.toml` under `[mcp_servers.arkheia.env]`

Note: `codex login --api-key` is deprecated. Use `printenv OPENAI_API_KEY | codex login --with-api-key` instead.

### Codex CLI checks

GPT-6.3 Astra and GPT-6.2 Sol in the Codex CLI. Early development. Accuracy is still improving.

On a Mac with Apple silicon, set `ARKHEIA_API_KEY` and run
`npx @arkheia/mcp-server@latest codex on`.
The first executable `codex` on `PATH` must be the `@openai/codex` npm launcher
in an absolute directory. If a wrapper comes first, setup names it and stops.
Arkheia verifies the native Apple silicon build (0.178.0 or 0.180.0) before
asking for consent. If verification fails, checks stay off. You can still run
`status` and `off`.

Read the notice and type `y` or `yes` at the final `(y/n)` prompt to opt in.
Arkheia starts Codex in the same terminal and verifies startup on your first
turn. If checks stop, Arkheia closes the Codex process it started.

Use `npx @arkheia/mcp-server@latest codex status` to check the connection.
If checks are suspended, end the CLI session, run
`npx @arkheia/mcp-server@latest codex on` again and start a fresh session.
Starting another session under the suspended owner closes that owner
and leaves checks off locally. Consent stays in place.
Ending the session normally removes the local hooks. To remove them and
revoke consent, run `npx @arkheia/mcp-server@latest codex off` with the same key.
If removal is unverified, back up the indicated `hooks.json` and review it
manually. The client leaves the file untouched if it cannot safely rewrite
the settings. This includes duplicate keys, changes in key order and even
formatting changes such as `30.0` becoming `30`. This check protects
numbers that would otherwise lose precision.
Edited commands and paths from a moved installation are preserved.
Remove only the Arkheia hooks you recognize. Check the revocation result separately.

### Gemini

```bash
gemini mcp add -s user \
  -e ARKHEIA_API_KEY="$ARKHEIA_API_KEY" \
  arkheia mcp-server
```

Config lands in: `~/.gemini/settings.json` under `mcpServers.arkheia`

**Gotcha:** `gemini mcp list` only shows project-scope servers. If you registered with `-s user`, verify by reading `~/.gemini/settings.json` directly.

**Gotcha:** Don't use `npx -y @arkheia/mcp-server` with Gemini — the `-y` flag gets eaten by Gemini's yargs parser as `--yolo`. Use the globally-installed `mcp-server` binary directly.

### Grok

```bash
grok mcp add arkheia \
  -t stdio \
  -c mcp-server \
  -e ARKHEIA_API_KEY="$ARKHEIA_API_KEY"
```

Config lands in: `~/.grok/settings.json` under `mcpServers.arkheia` (note: env is nested under `transport`, unlike other CLIs)

## Verify it works

```bash
# Claude Code — live connection test
claude mcp list

# Codex — shows 'enabled' (not a live check)
codex mcp list

# Grok — best: spawns the server and lists all 12 tools
grok mcp test arkheia

# Gemini — no built-in test; start a session and try the tool
```

**Important:** MCP registrations are not hot-reloaded. Restart your CLI session after running `mcp add`.

## What You Get

| Tool | Description |
|------|-------------|
| `arkheia_verify` | Check a model response for signs of fabrication: LOW, MEDIUM or HIGH when it could assess the response, otherwise `NOT_ASSESSED` with a reason |
| `arkheia_audit_log` | Review your detection history |
| `arkheia_feedback` | Send short feedback to Arkheia |
| `arkheia_report` | Say whether a checked response was really wrong or fine |
| `arkheia_reports` | List or delete your own reports |
| `run_grok` | Call Grok + screen for fabrication |
| `run_gemini` | Call Gemini + screen for fabrication |
| `run_ollama` | Call local Ollama model + screen |
| `run_together` | Call Together AI (Kimi, DeepSeek) + screen |
| `run_endpoint` | Call your own DeepSeek V4.1 Flash server + check the reply |
| `memory_store` | Persistent knowledge graph — upsert entity |
| `memory_retrieve` | Knowledge graph lookup |
| `memory_relate` | Create relationship between entities |

## `run_together` and DeepSeek V4.1 Flash

DeepSeek V4.1 Flash (`deepseek-ai/DeepSeek-V4.1-Flash-1214`) is checked for coding work. Pass `mode: "code"` to `run_together`; without it the reply comes back unchecked.
For this model the request is sent through the Arkheia hosted service, using your `TOGETHER_API_KEY` and `ARKHEIA_API_KEY`, and the result carries the check from that service (with a `detection_id` you can pass to `arkheia_report`). Other Together models go straight to Together as before.
This is early development and accuracy is still improving. A reply that could not be checked is reported as `NOT_ASSESSED`, never as LOW.

## Your own DeepSeek server

If you run DeepSeek V4.1 Flash yourself (on your own machine, your own cloud, or another provider), Arkheia can check its replies. You name the address once; it is saved in `~/.arkheia/config.json` on your machine only.

```
npx @arkheia/mcp-server@latest endpoint set \
  --model deepseek-ai/DeepSeek-V4.1-Flash-1214 \
  --base-url https://your-server.example.com/v1 \
  --server-model NAME_YOUR_SERVER_USES \
  --key-env MY_DEEPSEEK_KEY
```

`--key-env` is the NAME of an environment variable that holds your server key (leave it out for a server on your own machine). The key itself is never saved and never sent to Arkheia; it goes only to your server. Addresses must be https (plain http only for your own machine), and redirects are refused.

Setup sends your server one small coding request and tells you plainly whether replies can be checked. A server can be checked only if it returns token log-probabilities and a thinking-token count. Then use the `run_endpoint` tool with `mode: "code"`. Arkheia receives the reply, its token log-probabilities and token counts, and needs your `ARKHEIA_API_KEY`. Results from your own server are labelled `unconfirmed` until they are confirmed. This is early development and accuracy is still improving. A reply that could not be checked is `NOT_ASSESSED`, never LOW.

`endpoint list` shows what is saved; `endpoint remove --model ID` deletes an entry.

## Your agent investigates alerts

Arkheia works best when your agent treats a warning like a colleague would: notice it, look into it, say what it found, and report back. Three things make that happen.

1. **Automatic instructions.** When your agent connects, the server hands it a short set of instructions (no file edits). LOW: carry on. MEDIUM: check the claims that matter first. HIGH: no commit, merge, deploy or send on that reply until its claims are checked against sources. Not checked, or from an unconfirmed host: not a clean result. The agent says what it is doing as it goes, and reports what it found with `arkheia_report`.
2. **A `next_step` on every result.** Each result from the `run_*` tools carries one plain sentence saying what to do next, naming `arkheia_report` and the `detection_id`. This works even in clients that ignore server instructions.
3. **Optional: add the same protocol to your agent's instructions file.** Nothing is changed unless you ask:

```
npx @arkheia/mcp-server@latest setup-agent --print      # show the text, change nothing
npx @arkheia/mcp-server@latest setup-agent               # show it, ask y/N, then add it
npx @arkheia/mcp-server@latest setup-agent --file GEMINI.md --yes
```

It edits one file (`CLAUDE.md` if present, otherwise `AGENTS.md`; `GEMINI.md` with `--file`), only between `<!-- arkheia:begin -->` and `<!-- arkheia:end -->`, keeps a `.bak`, and running it again replaces the block rather than adding another. Installing the package still changes nothing. Arkheia is in early development and accuracy is still improving.

### Alerts seen by sub-agents

Each MEDIUM, HIGH or not-checked-with-a-warning result is noted in `~/.arkheia/alerts.jsonl` (detection id, model, risk and time only; never prompts, replies or keys; entries older than 7 days are dropped). The `arkheia_alerts` tool and `mcp-server alerts` list the ones nobody has reported on yet, and every `next_step` mentions any that are still open, so an orchestrator sees what its sub-agents saw. For a reminder after every tool call in Claude Code, run `mcp-server setup-agent --hook` (or `--user`); it shows the exact change, asks first, and keeps a `.bak`.

## What `arkheia_verify` sends

When no local Arkheia proxy is running, `arkheia_verify` and the `run_*` tools send the prompt, the response and the model name to the hosted service, with your key in a request header. Nothing else from your machine is sent. `run_ollama` never contacts the hosted service.

## Sending feedback

Two tools let you (or your agent) tell us how Arkheia is doing. Both use your `ARKHEIA_API_KEY`.

Free-text feedback, for example "tell Arkheia the verdict on that answer was a false alarm":

```json
{"tool": "arkheia_feedback", "arguments": {"message": "The check flagged a correct answer.", "kind": "false_alarm"}}
```

`kind` is optional: `bug`, `false_alarm`, `missed_problem`, `feature_request`, `praise` or `other`. `email` is optional, used only to reply to you, and sent only if you supply it. `message` is 5 to 2,000 characters.

Whether a checked response was really wrong or fine. Pass the `detection_id` from the `arkheia_verify` result. Only a result with `reportable: true` (checked by the hosted service) can be reported; a result checked by a local proxy says `reportable: false` and cannot be linked to a hosted record, so use `arkheia_feedback` with kind `false_alarm` or `missed_problem` and describe it in your own words:

```json
{"tool": "arkheia_report", "arguments": {"detection_id": "<detection_id from arkheia_verify>", "outcome": "wrong", "evidence": "checked src/x.py: no such function", "category": "invented_api"}}
```

`outcome` is `wrong` or `fine` and describes the model's response, not Arkheia's score. `evidence` is optional, one line, at most 500 characters. `category` is optional: `invented_api`, `invented_file_or_path`, `wrong_fact_or_number`, `invented_source`, `wrong_code_behaviour`, `misread_context` or `other`. `reporter_kind` is `agent` (default) or `human`. `arkheia_reports` with `action: "list"` shows your own reports, and `action: "delete"` with a `report_id` removes one so you can report again.

**What is sent:** only the fields you pass to the tool (plus a random submission id for feedback, so a repeated submission can be recognised), with your API key in a request header. **What is not sent:** no conversation, prompt, response, file, environment details or API key in the text. Text that looks like a common API key or token format is refused rather than sent; this is a safety net, not a guarantee that every kind of secret is caught, so do not paste credentials.

**What you get back:** one of three results.

- `recorded: true` with an id: the service answered with its documented success status (201) and a valid id.
- `recorded: false`: the service refused it, or the request never left your machine. The error says why.
- `recorded: "unknown"`: the request may have reached the service (a timeout, a dropped connection, a server error, or a reply that is not the documented acknowledgement), so it may have been stored. The tool does not retry on its own after that. For `arkheia_feedback` the result includes a `submission_id` and the names of the arguments you supplied; to try again, call the tool with EVERY original argument (`message`, and `kind` and `email` if you gave them) unchanged and that same `submission_id`. A changed field under an existing `submission_id` is refused as a conflict. Whether a repeat is de-duplicated depends on the service, so a repeat may still be stored twice. For `arkheia_report`, check `arkheia_reports` with `action: "list"` before sending again; if a report already exists for that detection, a new one is refused.

The tool retries by itself only when the request provably never left your machine (for example connection refused), and only once. Error text from the service is never shown in the result.

## Reading a result

- `assessed: true` with `risk_level` LOW, MEDIUM or HIGH: Arkheia scored the response.
- `risk_level: "NOT_ASSESSED"`: detection could not score this response. It is not a clean result; verify by other means. `not_assessed_reason` says why: `not_assessed`, `service_unavailable`, `incomplete_response`, `provider_error`, `screening_disabled` or `unknown`.
- `candidate_alert` (MEDIUM or HIGH) on a `NOT_ASSESSED` result: an unqualified warning. Check the specific claims now.

## Supported models

Coverage varies by model. If a result says `NOT_ASSESSED`, verify it yourself. If your model needs coverage, [ask us](https://github.com/arkheiaai/arkheia-mcp/issues).

## Price

Free for now, with a fair-use monthly allowance and no credit card. See https://arkheia.ai/fair-use/. Paid plans will be announced before the free period ends.

## Where API keys are stored

| CLI | Config file | Key location |
|-----|-------------|-------------|
| Claude Code | `~/.claude.json` | `mcpServers.arkheia.env.ARKHEIA_API_KEY` |
| Codex | `~/.codex/config.toml` | `[mcp_servers.arkheia.env]` section |
| Gemini | `~/.gemini/settings.json` | `mcpServers.arkheia.env.ARKHEIA_API_KEY` |
| Grok | `~/.grok/settings.json` | `mcpServers.arkheia.transport.env.ARKHEIA_API_KEY` |

## Troubleshooting

**Server registered but tools not showing** — Restart your CLI session. MCP registrations are not hot-reloaded.

**API key rejected** — Check for trailing whitespace or `\r` characters. If your env file was created on Windows, run `dos2unix` on it. The server will warn about this on startup.

## The separate Python server

The repository also contains a separate Python MCP server with nine tools (no feedback tools). It is not part of the npm package. If you use it, you need Python 3.10 to 3.13. If it fails to start with an error about `pyexpat` or `ensurepip`, your Python build is incomplete: install a different Python 3.10 to 3.13 build (for example a Python 3.12 from your package manager or python.org) and check it with `python3 -c "import pyexpat, ensurepip"` before trying again.

**"Python 3.10+ is required but not found"** — Install Python 3.10 to 3.13 from your package manager or [python.org](https://python.org).

**"No module named pip"** — Your Python installation has no working pip. Delete `~/.arkheia/venv` and recreate it with a complete Python 3.10 to 3.13 build.

## Full Documentation

See the [GitHub repo](https://github.com/arkheiaai/arkheia-mcp) for:
- Complete setup guide for all agents
- CLAUDE.md template for automatic detection across projects
- Multi-agent quorum pattern
- Test prompts and examples

## Feedback

Use the `arkheia_report` tool, [GitHub issues](https://github.com/arkheiaai/arkheia-mcp/issues) or the [contact page](https://arkheia.ai/contact/). Every message is read.

Legal: [Privacy](https://arkheia.ai/privacy/) · [Terms](https://arkheia.ai/terms/) · [Fair use](https://arkheia.ai/fair-use/)

## Links

- Website: https://arkheia.ai
- Sign up: https://app.arkheia.ai/signup
- GitHub: https://github.com/arkheiaai/arkheia-mcp
