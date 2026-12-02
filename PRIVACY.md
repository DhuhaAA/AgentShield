# Privacy policy — public launch pending

Operator: Dhuha Abdulhussein. This policy takes effect on the actual public launch
date, which is pending. No public service is deployed. The preferred hostname is
agentshield.onrender.com, subject to availability; it is not confirmed or reserved.
The intended provider is Render, with Oregon, USA preferred subject to availability,
and Free Web Service only. Actual region, plan, hostname and launch date must be
verified and published before public use.

The application receives native source text, task text, allowed/denied scopes and
the selected supported variant. A short-lived local worker processes each accepted
analysis. Input and report are temporarily held in request/worker memory and
returned to the current browser. There is no intentional server-side persistence
of submissions or reports, account, database, submission history, shared report
cache, analytics, advertising tracker or external AI provider. No API key or visitor
account is required. The current report stays in browser memory; explicit JSON
downloads contain your inputs and remain wherever you save them.

Application access logging is disabled. The implementation does not log bodies,
tasks, scopes, reports, credential headers or query parameters. Queries are rejected.
The global limiter stores at most 60 monotonic timestamps, expiring after 60 seconds
subject to event-loop scheduling, plus bounded current connection/request counts.
It stores no IP or per-user identifier. Worker cleanup retains only the latest
PID/exit/reap status in process memory. No submitted-content files are written.
Temporary memory is not a cryptographic erasure guarantee; OS, browser, network,
crash and hosting records are outside this application promise.

Render would terminate HTTPS and may process network/request metadata and platform
logs. Its current documentation describes workspace-dependent retention, but the
actual workspace plan, service configuration, forwarding, retained fields and
retention remain pending verification. Application logging settings do not disable
platform logging. No hosting account was accessed. See [Render logging](https://render.com/docs/logging)
and [Render privacy](https://render.com/privacy). Ephemeral storage does not prove
deletion of provider or downloaded records.

The public security/privacy reporting channel is pending. The owner prefers GitHub
private vulnerability reporting once a separate public repository exists and the
feature is enabled and verified. No personal email address is published. This is
not yet an active reporting channel; the owner must supply its working URL and
request-handling process before launch. See [security boundaries](SECURITY.md).

Do not submit secrets, personal or organizational records, private conversations,
sealed evaluation material or content you lack rights to use. Closing the page
does not delete downloads, browser history or possible hosting records. No absolute
privacy, guaranteed deletion or universal legal-compliance claim is made.
