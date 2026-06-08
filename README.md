# mcp-plugin-scanner

**Supply-chain admission scanning for MCP plugins.** Before you plug a
third-party MCP server (and its skills) into an agent, scan it the way you'd
scan any package headed for production: check its dependencies for known CVEs,
flag over-broad tool permissions and prompt/secret red flags, score it against
an admission threshold — and gate it behind a merge request a human reviews.

An MCP plugin is just code from the internet that you're about to give an agent
hands with. This tool treats it like one.

```
mcp-plugin-scanner submit https://github.com/owner/some-mcp-server --ref v1.2.3
mcp-plugin-scanner audit  https://github.com/owner/some-mcp-server --ref v1.2.3 \
    --open-mr --mr-repo ../my-catalog
```

## What it does

```
DISCOVER → SCAN → ANALYZE → SCORE        (submit)
            ↓ rejected
        REMEDIATE → VERIFY → admission MR (audit --open-mr)
```

- **DISCOVER** — clone the plugin repo (optionally at a pinned tag).
- **SCAN** — run a vulnerability backend over its dependency tree; flag tools
  whose descriptions grant unrestricted scope.
- **ANALYZE** — static scan of the system prompt / `SKILL.md` for prompt-injection
  patterns and hardcoded secrets.
- **SCORE** — 0–100 against an admission threshold (default 70). CVEs, risky
  tools, and static flags each carry a penalty.
- **REMEDIATE / VERIFY** (`audit`) — if rejected, ask the backend to patch the
  dependencies, re-scan, and re-score.
- **admission MR** — when the remediated plugin passes, open a merge request
  adding its manifest to your catalog repo. **Nothing self-merges** — a human
  reviews and clicks merge.

## Install

```bash
pip install mcp-plugin-scanner        # or: pipx install mcp-plugin-scanner
```

Requirements: Python 3.11+, `git`, `npm` (to generate a lockfile when a repo
ships none), and — for `--open-mr` — the [`glab`](https://gitlab.com/gitlab-org/cli) CLI.

## Scanner backends

The scanner core is backend-agnostic. Backends implement a small interface
(`backends/base.py`) and register in `backends/__init__.py`.

| Backend | Status | Notes |
|---------|--------|-------|
| `rootio` (default) | shipped | Uses the [Root.io](https://root.io) scanner/patcher. **Requires a `ROOTIO_API_KEY`** and the `rootio_patcher` binary. Detects **and remediates** (patched dependency aliases). |

> **Heads up:** the shipped backend requires a Root.io API key — without one,
> the scan can't run. Adding a key-free backend (e.g. [OSV](https://osv.dev) or
> `npm audit`) is a welcome contribution; the interface is built for it.

### Configure the Root.io backend

```bash
cp .env.example .env
# set ROOTIO_API_KEY=...   (get one at https://root.io)
export $(grep -v '^#' .env | xargs)
```

## Usage

### Scan a public plugin

```bash
mcp-plugin-scanner submit https://github.com/owner/mcp-server --ref v1.2.3 --verbose
```

Exit code is `0` if approved (score ≥ threshold), `1` if rejected — handy in CI.

### Scan, remediate, and open an admission MR

```bash
mcp-plugin-scanner audit https://github.com/owner/mcp-server --ref v1.2.3 \
    --open-mr --mr-repo /path/to/catalog-repo
```

This writes `mcp-servers/<name>@<version>-<backend>.yaml` into your catalog repo
on a fresh `plugin/<name>` branch and opens a GitLab MR. The catalog layout is
configurable: `--mr-subdir`, `--mr-branch`.

## How scoring works

```
score = 100
        − 20 × (CVE count)
        − 15 × (risky tools)
        − 25 × (prompt-injection + hardcoded-secret flags)
        (floored at 0)
admit if score ≥ 70
```

## Security & honesty notes

- **No fabricated findings.** The scan reports exactly what the backend returns;
  static analysis reports exactly what the patterns match. If a scan can't run
  (no key, no binary), it says so rather than inventing results.
- **`.env` is gitignored.** Never commit API keys.
- This is a detection-and-gating aid, not a guarantee. A passing score means
  "no *known* issues by these checks," not "safe."

## License

Apache-2.0. See [LICENSE](LICENSE).
