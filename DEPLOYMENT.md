# Publication and Render setup — instructions only

No publication or deployment is authorized by this file. Complete owner review of
the candidate and unresolved hosting/isolation risks before authorizing a trial.
Only this standalone distribution may become a new repository/build context. Never
copy the private research checkout, history, credentials, models or raw results.

After separate publication authorization, verify the reviewed file manifest, create
a new empty repository and initialize Git inside this standalone directory only.
Review git status before committing/pushing. Keep MIT LICENSE and all seven notices.
Do not reuse private history. Enable GitHub private vulnerability reporting, verify
its actual working URL, and update SECURITY.md and PRIVACY.md with that channel.

After separate trial authorization, create a Render Python Web Service using only
that sanitized repository. Select Free explicitly; no paid service, database,
persistent disk or automatic upgrade. Prefer Oregon, USA, if available. Confirm the
actual service hostname; agentshield.onrender.com is a preference, not a reservation.
Creation initiates deployment, so do not create/connect a service before approval.

Use Python 3.14.10 (.python-version and PYTHON_VERSION), build command
`python -m pip install --require-hashes -r requirements.lock`, start command
`python -B -m agent_public`, health path /healthz, and automatic deploys Off.
Render supplies RENDER=true, PORT, RENDER_EXTERNAL_HOSTNAME and RENDER_EXTERNAL_URL.
The launcher automatically binds 0.0.0.0:PORT and accepts the exact platform hostname
and HTTPS origin. No AGENTSHIELD_* variables are required for the assigned Render
domain; remove stale manual values. For verified custom domains only, optionally
set AGENTSHIELD_ALLOWED_HOSTS and AGENTSHIELD_ALLOWED_ORIGINS to additional exact
hostname/HTTPS-origin pairs, with no trailing slash, wildcard or path. Outside
Render, explicit production mode still requires all three host/origin/PORT settings;
normal local development binds 127.0.0.1 (default port 8787). Startup logs show only
the selected mode, binding address and port, without request or environment data.
Do not add API keys, model caches or private environment variables.

render.yaml prepares these settings but does not verify a hosting account, reserve
a hostname or prevent initial deployment when a service is created. Forwarded
headers remain disabled. No per-IP rate claim depends on proxy headers.

Before admitting visitors, verify on the actual service: Python version and exact
dependency closure; worker filter installation and safe failure; correct Host/Origin
and health routing; REVIEW/NO_REVIEW_SIGNAL/ABSTAIN; maximum accepted sizes/scopes;
concurrency, header/body deadlines, worker timeout/reap/recovery; cold startup and
memory under the actual free plan. Do not disable isolation to make a failed trial
pass. If unsupported, stop the trial and review an alternative isolated host or a
static recorded-only presentation separately.

Verify actual region, workspace and service plans, platform request/runtime logging,
forwarding and retention. Render documentation describes retention by workspace
plan, which does not establish this account's settings. Confirm no paid resources
or upgrade/billing behavior is enabled. Fill the effective privacy date with the
actual public launch date only after approval. Revalidate the final policy wording.
No real Render proxy, cold-start, account or edge-limit verification is claimed yet.
