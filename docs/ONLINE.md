# `pyspector online` — autonomous, verified-only research

`pyspector online` is PySpector's autonomous research mode, the Python-ecosystem
counterpart of JSSpector's. It discovers public Python repositories, statically
scans them, **dynamically proves** the high/critical findings by exploiting a
disposable copy of the app, attempts a proven fix, gates on an independent peer
review, and privately reports only confirmed exploits to Satori so the owner is
notified. The anonymous fix recipes it learns are promoted to the shared corpus.

Nothing is published on a model's say-so. AI is a bounded *proposer*; the
deterministic verifier and its oracles are the authority.

## What makes a finding true (the CIA routes we prove)

A static finding becomes *proven* only when a request drives attacker-controlled
input to the sink and an oracle that only a real exploit can satisfy fires, and a
same-route negative control shows the signal is not normal output.

| Class | Rules | Oracle | CIA |
|---|---|---|---|
| SSTI | `SSTI001` | Jinja `{{a*b}}` → product in response | C/I/A |
| Code injection | `PY507`, `PY001` | Python `a*b` → product in response | C/I/A |
| Command injection | `PY102`, `PY103` | shell `$((a*b))` → product; or blind `id` → callback `uid=` | C/I/A |
| Path traversal | `PATH813`, `OPEN1149` | `/etc/passwd` → `root:x:0:0` | C |
| SQL injection | `PY101`, `ORM002` | backend error signature (works vs embedded SQLite) | C/I |
| SSRF | `SSRF_001` | out-of-band callback to the marker service | C |
| Deserialization | `DESER*`, `AI201-206` | pickle/YAML gadget → callback carrying `uid=` | C/I/A |

The computed-response oracle is the strongest: the request carries the factor
*expression*, never the product, so a reflected echo of the payload cannot satisfy
it. For out-of-band classes the proof is a callback to a **unique per-run token** —
unforgeable, so token freshness is itself the control.

## Runtimes — Docker is optional

The verifier runs the target in one of two runtimes (`--runtime`):

- **`local`** (default inside a disposable sandbox such as a Satori job): the app
  runs as a child process; the marker service is on loopback. No Docker.
- **`docker`**: the app runs in a container built from the checkout, with the
  marker reachable via `host.docker.internal`. Preferred on a workstation, and the
  path that can stand up a real Postgres/MySQL/Mongo service the app needs to boot.

Launch detection recognizes Flask (`app = Flask(...)`), FastAPI/Starlette
(`app = FastAPI(...)`) and Django (`manage.py runserver`), binding the app to a
port the verifier chooses.

## Pipeline

1. **Discover** — GitHub search, `language:python`, recently pushed, partitioned
   by star tier only to beat the 1,000-result ceiling, deduplicated, most-forked
   first.
2. **Contactability gate** — a repo is pursued only if private vulnerability
   reporting is enabled or a contact email exists; otherwise it is skipped
   (`no-contact-channel` / `contactability-unknown`) and rechecked later.
3. **Scan** — `pyspector scan -f json`; each finding carries its route
   (method/path/entry params) so a request can be built.
4. **Prove** — the verifier exploits each verifiable finding in a disposable
   runtime; only `VERIFIED` findings continue.
5. **Fix** — a proven fix must kill the exploit while the app still serves; it is
   recorded as an anonymous, repository-neutral recipe.
6. **Peer review** (`--peer-review`) — one restricted, tool-free, non-persistent
   `claude-opus-4-8` adjudicator must return `publish_fixed`/`publish_unfixed`
   with a CIA impact, bound to the finding's fingerprint.
7. **Sync** — only approved, proven findings are uploaded to a private Satori
   report, keyed by `sync_key` (repo/revision/evidence) so it is idempotent. The
   owner contact channel travels as tags; Satori owns the disclosure.
8. **Evolve** — proven recipes are promoted into the corpus and, at drain,
   committed and tagged as one patch release (`--push-recipes` to push).

## Commands

```bash
pyspector online --preflight            # check tools/accounts, exit 0/1
pyspector online --no-sync              # shadow mode: prove + fix, no Satori writes
pyspector online --peer-review          # require Claude approval before publishing
pyspector online --evolve-root . --push-recipes   # promote + release recipes
pyspector verify PATH                    # prove the findings of one local checkout
python -m pyspector.verify PATH --report scan.json   # verify a prebuilt report (no core needed)
```

## Preflight

Every pass proves its tools and accounts before discovery: `git`, the scanner,
Docker (when `--runtime docker`), GitHub tokens, and — unless `--no-sync` — that
the Satori account can **create** a private report (a write-probe that creates and
deletes the smallest possible report, since read access ≠ write access).
