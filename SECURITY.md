# Security boundaries and reporting

AgentShield is research software for inspecting evidence, not a deployed agent
protector. The public edition supports native text, keyword and two TAMD variants.
Visitor task/scope settings are demonstration context, never authenticated authority.
No visitor code, browser, URL fetch, learned model or agent action is executed.

The server checks exact hosts/origins, rejects unknown fields/capabilities, bounds
JSON depth and input sizes, serves an explicit asset allowlist, sanitizes application
errors and sets no-store/CSP headers. Global rate/admission controls retain no client
identity. One worker runs without an analysis queue. Its fifteen-second exchange deadline
reflects measured local CPU throttling, followed by TERM/KILL/reap cleanup. OS process
creation precedes that exchange timer and is not itself guaranteed to meet a wall
deadline. Application access/content logging is disabled.

The locked Uvicorn HTTP/1.1 transport tracks at most eight connections, closes excess
connections, expires incomplete headers after three seconds and closes every
connection after its response. The application separately allows eight in-flight
requests and three seconds for a complete analysis body. OS pending-accept queues,
transient accept/close work and Render edge connections are separate. These bounds
are not a distributed DoS or fairness guarantee. Forwarded headers are not trusted;
no per-IP limit is claimed. Updating Uvicorn requires retesting the transport hooks.

Workers receive a minimal environment and stdin/stdout pipes, with core/file-size
limits zero, CPU two seconds, 32 file descriptors and Linux address space 256 MiB.
Linux x86_64/aarch64 code additionally disables dumpability, sets no_new_privs and
installs a default-deny syscall allowlist after trusted imports. It permits limited
memory/time/signal/exit operations, stdin reads and stdout/stderr writes; file opening,
networking and creating/executing processes are denied. Unsupported architectures
or failed installation make analysis unavailable; there is no silent downgrade on
Linux. Python audit guards remain another layer. On macOS only the original audit
guards/resource controls apply, without a Linux syscall filter.

These restrictions are not a general-purpose hostile-code sandbox or proof against
all interpreter/kernel defects. Trusted imports run before the worker filter. The
ASGI parent still reads fixed assets and accepts connections, and receives submitted
content. Local container read-only/capability/network controls are test-environment
protections, not claimed Render features. Actual Render syscall-filter support,
architecture, proxy behavior and free-instance performance remain unverified until
an explicitly authorized trial. Hosting stays closed pending review of those risks.

Public reporting is pending. The owner prefers GitHub private vulnerability reporting
after a separate public repository exists and that feature is enabled and verified.
No personal email is published. Until its working URL is provided, do not represent
this as an available reporting channel. When available, send only revision, affected
component and a minimal benign reproduction privately. Never post credentials or
private inputs. No response SLA or certification is promised. Do not probe external
systems. Publication and deployment remain unapproved. See [privacy policy](PRIVACY.md).
