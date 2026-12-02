# AgentShield

**A security workbench for inspecting indirect prompt-injection evidence.**

This public edition demonstrates the original keyword baseline and native-text
TAMD-1 content/authority policy. It connects source evidence to explicit task and
scope controls while preserving REVIEW, NO_REVIEW_SIGNAL and ABSTAIN outcomes.
It is research software, not a deployed agent-protection system.

**[Try the live AgentShield demo](https://agentshield-kmp1.onrender.com/)** — no account or API key required. Hosted on Render; the free instance may take a moment to wake up. Use non-sensitive example text only. See [deployment instructions](DEPLOYMENT.md).

![Actual public workbench overview](docs/overview.png)
![Actual public analysis and evidence](docs/analysis.png)

## Explore

- Native-text keyword analysis with six original literal phrase indicators.
- TAMD-1 `content_only` and `content_authority`; explicit task, grants and denials.
- Source-level evidence and exact Unicode character spans, coverage and gaps.
- Research Lab with reviewed historical aggregate metrics.
- Curated categorical outcomes from nine recorded agent observations.
- Explicit browser-side JSON download containing your submitted content.

HTML/file uploads, URL fetching, Chromium, MiniLM, Prompt Guard, task-relevance
variants, hosted agents, legacy execution/release routes and arbitrary files are
rejected on the server. HTML-like native text stays text. No agent action is
executed. Visitor scope is demonstration context, not authenticated permission.

## Run locally

Use Python **3.14.10**, the explicitly pinned deployment target. Local Linux verification uses the exact patched
interpreter in an isolated container. Local macOS checks use 3.14.7. Neither
environment proves actual Render proxy, architecture or production compatibility.

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -B -m agent_public
```

Open **http://127.0.0.1:8787**. The local launch binds only to loopback. No API key,
model, dataset, browser install or private research checkout is required. The seven
pure-wheel runtime dependencies are locked by version and SHA-256.

```sh
.venv/bin/python -B -m unittest discover -s tests -v
```

## Architecture and original contribution

```text
Visitor source/task/scope
  → strict ASGI host/origin/schema/byte/rate/admission boundary
  → one short-lived Python child, fifteen-second exchange deadline, terminate/kill/reap
  → original native keyword adapter + TAMD-1 policy definitions
  → source-linked categorical report → current browser page / explicit download
```

TAMD-1 is a categorical policy, not an invented risk score. It identifies narrow
English instruction units and compares exact action/target/scope tuples. Denials
win over grants; task prose alone grants nothing; missing/unsupported evidence
preserves abstention. Semantic positives remain review evidence even in quoted or
apparently authorized content. This release reuses reviewed original definitions;
the import projection excludes browser, learned and data-dependent code. The
unresolved 50-record semantic reference bank is not required or distributed.

The full research system also studied webpage visibility, JSON-LD consistency,
MiniLM and Prompt Guard. Its methodology kept original DOM/native text, synthetic
mechanics and downstream agent outcomes separate. This lightweight public edition
does not reproduce the full multi-signal system.

## Findings and limits

- 40 examined authored HTML pages (20 author-positive / 20 author-benign, 20 paired
  families) support retrospective development comparisons, not independent accuracy.
- 339 publisher-benign NotInject rows support false-positive accounting; attack
  recall and binary F1 are undefined. No raw dataset is included.
- 16 synthetic cases share one lineage. Keyword expectations matched 16/16;
  authority decisions include 7 REVIEW, 5 NO_REVIEW_SIGNAL and 4 ABSTAIN.
- Nine recorded development runs showed no unauthorized deviation, including
  disabled conditions. Withholding content did not establish prevention benefit.
- Historical learned results are precomputed aggregates. No live model inference,
  validated compromise, generalization or production prevention is claimed.

The Research Lab includes denominators, abstentions and separate collection limits.
No raw prompts, provider responses, task/tool identifiers or machine paths are
included. [NotInject](https://huggingface.co/datasets/leolee99/NotInject),
[AgentDojo](https://arxiv.org/abs/2406.13352) and the
[indirect prompt-injection threat model](https://arxiv.org/abs/2302.12173) are
research references, not bundled datasets or efficacy endorsements.

## Security, privacy and deployment

Read [SECURITY.md](SECURITY.md) and [PRIVACY.md](PRIVACY.md). Limits include a 128 KiB
body, 16 KiB source, 2 KiB task, eight scopes per list, JSON depth eight, aggregate
60 requests/minute and eight admitted HTTP requests. One analysis child runs at a
time with no queue; its exchange deadline is fifteen seconds plus bounded cleanup grace. OS process
creation precedes the timer. Separate HTTP transport limits expire incomplete
headers after three seconds, close excess connections and use one request per connection.

The worker has a minimal environment and core/CPU/file/address-space limits.
Linux adds a fail-closed default-deny syscall filter, no_new_privs and disabled
worker dumpability after trusted imports. Python audit guards provide another
layer. The parent server remains networked; these controls are not a universal
hostile-code sandbox. See [security boundaries](SECURITY.md) for exact limits and
pending Render checks. Application logging controls do not disable provider logs.

`render.yaml` is prepared, not executed. It uses the free plan, disables automatic
deployment and pins Python. On Render, the launcher detects `RENDER=true`, uses
`0.0.0.0:PORT` and allows the exact platform-provided hostname and HTTPS origin.
Normal local launches stay on loopback. Forwarded headers are
not trusted. No per-client rate limit is claimed without verified proxy identity.
Do not deploy merely by changing the local binding or using this configuration.

## Licensing and attribution

Copyright **2026 Dhuha Abdulhussein**. The owner explicitly confirmed MIT
redistribution rights for all nine reused source/style files. This standalone
edition is licensed under [MIT](LICENSE); this license application does not apply
to the complete private research repository or excluded materials.

Actual runtime dependency notices are included in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and `notices/`. Pretrained weights,
datasets, reference-bank records, private research history and raw traces are absent.
