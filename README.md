# headscale-api-wrapper

## Container image tags

Every Release Docker build publishes `beclab/headscale-api-wrapper:sha-<7-character-commit>`
in addition to the existing version tag (or `latest` fallback). Both tags refer to
one multi-platform build for linux/amd64 and linux/arm64. The image labels include
the full source revision for traceability.

Use the SHA tag from the CI run for testing a specific commit. It is a Git commit
identifier, not an image digest: rebuilding the same commit can replace that tag.
Pin `beclab/headscale-api-wrapper@sha256:<digest>` when the exact image must remain
unchanged across restarts.

## Split DNS synchronization

Set `SPLIT_DNS_CONFIGMAP_NAME=headscale-split-dns` and `POD_NAMESPACE=os-network`
to enable publication. Set `POD_NAME` from the Downward API to enable best-effort
annotation acceleration. `SPLIT_DNS_APPLICATION_ENABLED` defaults to `true`;
`false` disables Application collection. Changes take effect on process restart.
The former `SPLIT_DNS_RESOLVERS_FILE` hostPath output is no longer supported.

The wrapper owns one ConfigMap and creates it only when GET returns NotFound.
Helm must not manage its data, and it must not have a Pod ownerReference:

- `user-resolvers.json`: sorted, deduplicated User domain array, initially `[]`.
- `application-resolvers.json`: Application domain array, initially `[]`.
- `split-resolvers.json`: merged domain-to-resolver map, initially `{}`.

User zones come from `bytetrade.io/zone`; Application domains come from
`spec.settings.customDomain` and `spec.userSettings[*].customDomain`, using only
`third_party_domain`. A bad application's JSON retains that application's last
valid in-memory snapshot without preventing other applications from updating.
These per-application snapshots survive relists but not process restarts.

Two independent collectors update immutable snapshots. A single coordinator
GETs, calculates, compares and PATCHes all changed keys with resourceVersion.
User publication never waits for Application's first successful list. Memory
snapshots take precedence over valid persisted source arrays. If neither User
source is valid, no update is published. If Application is unavailable, only
User is merged and the invalid/missing application key is left untouched.
Disabling Application clears that key to `[]` together with the merged result,
when User is valid. Historical merged output is never used to infer sources.
Successful empty lists clear the source; failed API calls do not.

`TAILSCALE_IP_FILE` defaults to `/var/lib/headscale/bootstrap/tailscale.ip` and
remains shared with the Tailscale sync container, which publishes a verified
IPv4. Only its parent directory is watched; periodic coordination runs every
30 seconds. Source keys contain no IP. An IP-only change patches only the merged
key. Nonempty output with invalid/missing IP writes no keys until recovery;
empty output requires no IP. Sources and merged output are committed atomically.

Conflicts, timeouts and uncertain responses are followed by a fresh GET and
recalculation, never a replay of an old PATCH. Failures back off up to 30 seconds;
new snapshots may wake retries sooner, with at least one second between failed
attempt starts. HTTP requests time out after 10 seconds. Transport is reused,
but each request rereads the projected service-account token. No capacity
budget, size precheck, or oversized-object fallback is implemented; an oversized
object can block User updates until data is reduced.

Only Headscale mounts the merged key, as a directory volume (not subPath) at
`/etc/headscale-split-dns`, with `optional: true`. Set its
`dns.split_resolvers_path=/etc/headscale-split-dns/split-resolvers.json`.
Headscale must start when the file is absent and watch all relevant changes in
the dedicated configuration directory, without filtering by the JSON filename
or `..data`. Each event reopens the configured JSON; unchanged hashes suppress
duplicate broadcasts and failed reads retain the last valid configuration.
30-second polling continues after watcher failure. No debounce is required for
this small directory. Wrapper does not read this mount.

On a successful changed merged result, annotation acceleration is scheduled
asynchronously for min(last publication + 500ms, first pending publication + 2s).
Each batch makes one attempt; new publications after the batch is taken form a
new batch. Failures and propagation races rely on kubelet periodic projection.
Annotation success does not prove that Headscale or clients have loaded the data.

The service account needs User and (when enabled) Application get/list/watch.
An `os-network` Role grants get/patch on the named ConfigMap, ConfigMap create,
and Pod patch. Create cannot be name-restricted, and Pod patch covers all Pods
and fields in that namespace; code only patches its own refresh annotation.
All containers sharing the service account share these permissions.

Use one replica with Recreate and rollout restart for normal operations. Direct
or forced Pod deletion can overlap writers; resourceVersion does not determine
which business snapshot is newer. This implementation accepts that boundary and
does not add leader election.

Run local tests with a dummy key (no real Headscale or Kubernetes credentials):

```sh
APIKEY=hskey-api-test go test -race ./...
```

Before release, validate a real ConfigMap `..data` update on Linux, startup with
no ConfigMap, restart preservation, User updates while Application fails, and
client DNS updates without reconnecting. Event-triggered loading must be proved
by Headscale's `trigger=fsnotify` log and expected content hash, not masked by
polling. Also exercise watcher closure and `trigger=poll` recovery. Local tests
do not establish kubelet projection latency or client propagation.

## Instance identity mode

One binary supports `--identity-mode=user-id|uuid` (or `HEADSCALE_IDENTITY_MODE`).
For normal server startup, an omitted setting defaults to `user-id`. Existing instances keep usernames;
new shared installations explicitly use UUID names (`u-<lldap-uuid>`).
The Olares chart stores the mode alongside the PostgreSQL password in the
existing Secret. Normal server startup does not inspect migration metadata.
The optional offline migration command described below is separate from server startup.
`LLDAP_READONLY_URL` is required for synchronization in both modes.

Startup uses the original SDK `Init` to fetch the full directory and establish
the baseline before starting NATS. It validates the configured identity mode
against Headscale before any writes. The initial gate blocks identity writes;
a confirmed startup conflict also makes `GET /readyz` return 503. Once startup
validation passes, ordinary request/sync errors do not close the global gate.
Each request still authenticates independently. UUID sessions validate token
issuance against the current account creation time; user-ID sessions keep
legacy behavior. Runtime manual database identity changes are outside this scope.

UUID directory fetch/parse/validation failures, including an invalid account
creation timestamp, return 503 from authentication middleware and the preauthkey
endpoint. Invalid sessions, absent accounts and tokens issued at or before account
creation return 401. In both modes, token-verification transport failures,
unexpected HTTP statuses (including 5xx), malformed JSON and missing usernames
return 503. Verification rejection (400 in the current LLDAP API, or 401/403)
returns 401. This changes error classification without adding calls or retries.
Successful key creation and device renaming fill the response owner name from the
already authenticated/authorized username, without another directory lookup or a
new display-name conversion error. Other response fields and numeric IDs remain.
`/readyz` is excluded from access logs; panic recovery remains enabled.

NATS uses the original `OnChanges` / `applyChanges` incremental path. The callback
already carries user IDs and UUIDs, including removed users' old UUIDs, so the
wrapper does not query LLDAP again. Additions/updates run before removals, as in
the original flow; a UUID replacement creates the new identity and revokes the
old one without transferring devices or policy. Both halves are attempted and
errors are returned to the SDK for its existing retry behavior. No directory
cache or independent timer is added. Without NATS, the original periodic full
reconcile remains; it and startup attempt cleanup then creation independently.
Startup reconciliation errors keep the existing full-reconcile retry loop active
before either driver starts. Logs call this "initial reconciliation incomplete";
cleanup is not abandoned merely to start incremental consumption.

Revocation removes policy references, nodes and then the user. Audit logs retain
known usernames, UUIDs and numeric IDs; unknown usernames after restart are
explicit, and no node deletion counter is maintained. UUID policy conversion
stays strict: reads/updates may fail until stale references are removed.

Policy reads and conversions reuse the directory pinned to the request. An actual
UUID policy write still fetches one additional directory snapshot and compares
the entire username-to-UUID-name mapping before submitting to Headscale. Unrelated
account changes can therefore reject the write for retry. The discussed removal
of this check is not implemented, and the check is not a cross-service transaction.
There is no cross-request directory cache: UUID authentication fetches the full
directory once per request; response owner-name presentation adds no fetch.

Malformed UUID directory accounts are still rejected rather than quarantined.
They can prevent initial validation (writes blocked, readiness remains 200) or
make an incremental batch keep failing, affecting other users' synchronization.
A missing UUID cannot safely identify which old Headscale identity to preserve;
there is no automatic skip-and-sweep behavior for this case.

The SDK used by builds is `third_party/lldap-clients-go`, unchanged by this work.
Its timer starts after consumer setup; there is no independent fallback while
setup/restart is blocked. UUID/creation-time-only changes are ignored by the SDK
diff. A missed same-name recreation is not guaranteed to be repaired by later
events or the timer; restart performs a full reconciliation. No custom SDK
callbacks or historical identity database are introduced.

The prior UUID migration implementation is archived on
`archive/headscale-uuid-migration-20261204` (commit `e1e973a3f8b3c97869c5d4b600f923865ea0f1d2`).
Do not run that migration concurrently with this service. It is not included in
this runtime or required to upgrade a user-ID instance.

Image publishing uses the existing `.github/workflows/release-docker.yml`.
The dedicated `dailybuild-uuid.yml` experiment workflow has been removed.


## Offline user-ID to UUID migration (deployment integration pending)

`migrate-identity` is an initContainer command, not a server startup action. Stop
all Headscale/wrapper processes first, including Headscale itself: blocking only
wrapper requests is insufficient because Headscale retains users and policy in
memory. Run the initContainer before Headscale and wrapper start, in their shared
Pod or with explicit cross-Pod ordering; the previous Headscale process must have
exited before migration starts. Start fresh processes afterward to load the new
database state. Olares deployment integration is not included in this branch.
Do not run it against a live production database.

Initial mode is supplied by the Olares chart, not inferred by the migration
command. The chart change merged on 2026-12-05 (`f5d8a04c1`, PR #4580) handles
historical Secrets as follows:

- An existing `os-network/headscale-postgres-secret` without `identity-mode`
  receives `user-id` when the current chart is applied.
- An existing `user-id` or `uuid` value is preserved.
- With no existing Secret, a new installation receives `uuid`.
- A present but empty or invalid value fails chart rendering; it is not treated
  as an absent key.

An older installation can therefore upgrade directly without first installing
an intermediate mode-aware version, provided its existing Secret is retained
and the current chart is applied with cluster lookup access. Deployment integration
must supply the initContainer with the same Secret's `identity-mode` key. Merely
replacing the wrapper image does not populate the key or invoke migration.
Unlike normal server startup, `migrate-identity` requires an explicit valid
initial mode from `--initial-mode` or `HEADSCALE_IDENTITY_MODE`; missing, empty
and invalid values remain errors. Direct/manual invocations must supply it too.

The command needs no APIKEY. UUID initial mode clears a stale mode file and exits
without contacting PostgreSQL or LLDAP; the server keeps its Secret configuration.
User-ID mode queries `olares_identity_migration`, skips completed work, or converts
user names and inserts a policy, recovery mapping and completion record in one
PostgreSQL transaction. The original policy remains historical; only the latest
policy is active. Numeric user/node IDs, keys and node rows are not modified.

For a stopped, verified PostgreSQL deployment, pass the DSN via the existing
Secret as `HEADSCALE_MIGRATION_DSN` (libpq format, including TLS settings), and
`LLDAP_READONLY_URL` via the existing internal directory endpoint. Never put the
DSN or credentials in command arguments or logs. Invocation:

```sh
/headscale-api-wrapper migrate-identity \
  --initial-mode=user-id \
  --mode-file=/var/run/headscale-identity/mode \
  --policy-mode=database
```

The migration uses local projections of the Headscale PostgreSQL schema, not
Headscale libraries. Verify schema compatibility before deploying against a new
Headscale version. An unknown/missing policy mode remains an error. A known
`--policy-mode=file` skips conversion after confirming no completed migration
and safe old state; it writes user-ID without querying LLDAP or converting policy.
An already-completed migration still selects UUID. The migration account needs metadata CREATE,
SELECT/INSERT/UPDATE permissions and table-lock privileges for users, policies,
nodes and metadata. Headscale's schema migrations are never invoked.

Defaults: 60s attempt, 15s LLDAP retry budget within that attempt, 2s lock timeout,
10s per SQL statement inside the write transaction, and a separate 10s outcome
confirmation budget. Only an errored COMMIT triggers up to three confirmation
attempts, one second apart, sharing that single budget. Transient connection,
lock and timeout failures can retry; invalid markers, incompatible schemas and
inconsistent data stop immediately. Confirmation retries never repeat migration
writes. Diagnostic persistence is limited to 2s. Reserve additional system-upgrade time
for service readiness. No policy compiler or child process is used.
Confirmed rollback preserves user-ID;
an uncertain outcome, unreadable marker or failed mode-file write exits nonzero.
Do not turn those errors into successful startup. The user-ID server entrypoint
must explicitly pass the generated file through `--identity-mode`; missing or
invalid files must never fall back to the Secret. No Secret patch is performed.

Deferring on temporary directory failures is intentional: after the bounded
LLDAP wait, a successful safety confirmation preserves user-ID so migration
alone does not hold up service startup. This does not guarantee that the whole
Pod or system upgrade succeeds; Headscale and other dependencies still have
their own startup requirements. No background migration runs after deferral.
A lock timeout is not automatically a deferral or a fatal error: confirmation
tries to acquire the locks again. If they become available and old state is
safe, startup can continue in user-ID; if the outcome cannot be confirmed, the
command exits nonzero. COMMIT confirmation's ten-second budget includes
connection setup, SQL, locks and retry delays; it does not guarantee that all
three attempts can finish.

To retry a deferred migration, first resolve the logged cause (for example,
restore LLDAP availability or let user-ID reconciliation clean up deleted users).
After deployment integration has been installed, schedule a restart of the
shared Headscale/wrapper Pod so its migration initContainer runs again. Ensure
that the old Headscale process has exited before the replacement initContainer
starts; restarting wrapper alone is not sufficient. If they are in separate
Pods, use an explicit stop/migrate/start maintenance sequence. Do not exec the
migration command into a live Headscale deployment, erase completion metadata,
or change the Secret to force a retry. This branch has not wired the command
into Olares yet, so restarting the currently deployed Pod alone does not invoke
this migration. During a retry, inspect the migration logs and the metadata
record with key `completed`; the latest `failure` record is diagnostic only and
may remain after a later successful migration.

An unwritten plan cancelled because inputs changed is separate from an uncertain
write/COMMIT outcome. Under fresh locks it rechecks completion and the current
legacy identities, node ownership and, when changed, policy identity references.
Valid old-mode changes can safely defer; a UUID identity without a marker or
unverifiable changed references still blocks. Unknown changed policy schemas
fail closed. Once any business SQL is attempted, confirmation remains strict:
without a completion marker the original snapshot must be intact. No relaxed
fallback is used for lost UPDATE or COMMIT responses.

Recovery mappings are for manual investigation, not automatic reverse migration
once service writes resume, and do not replace database backups. Account matching
requires valid directory creation times not later than Headscale user creation;
missing/recreated users and unsupported provider fields defer migration. This
assumes trusted, chronologically consistent account timestamps; restored or
manually edited identity history needs manual review. Policy conversion only rewrites supported identity references using the existing
wrapper converter. It does not compile Headscale authorization results or prove
permission equivalence. Unknown top-level fields and embedded tests/sshTests are
rejected conservatively, even without user references; unsupported nested identity
references also defer migration. Headscale has no assumed bootstrap admin. Every stored Headscale user must map
to an LLDAP business account; LLDAP's internal admin is excluded from that set.
An unexpected Headscale `admin` user or unmapped `admin@` policy reference defers
migration under the same rules as any other unmapped identity. The
converted policy must also pass the UUID server's reverse identity conversion
before any writes. This checks readability, not authorization equivalence.
Supported fields are groups, tagOwners, acls,
ssh, grants, autoApprovers and hosts. Tests verify exact expected replacements
and rejection of unsupported inputs.

The release workflow and Dockerfile retain their original build flow. No
Headscale fork dependency, extra GitHub credential or source-SHA check is needed.
Migration validation runs locally with disposable PostgreSQL, including real
disconnect and timeout tests. No separate remote migration CI is required.
Set `MIGRATION_TEST_DSN` when running the suite; without it, database cases are
skipped and the run does not validate transaction recovery. Build a test image
locally and verify its normal server startup and offline migration before release.

For PostgreSQL fault tests use a disposable database only; each test creates and
drops an isolated schema. Without the variable these tests explicitly skip:

```sh
APIKEY=hskey-api-test MIGRATION_TEST_DSN="$TEST_DATABASE_DSN" go test -race ./...
```

Coverage includes atomic rollback after each write stage, recovery of committed
results after a lost acknowledgement, uncommitted outcomes, outstanding locks,
unknown markers, directory failure, mode-file handling, policy rename positives
and unsupported-policy rejection. PostgreSQL tests use a local protocol relay
to disconnect before forwarding COMMIT, drop its successful server response,
withhold that response until the actual driver deadline, and deny confirmation
connections. They also cancel a real pg_sleep-triggered UPDATE and verify rollback.
These are wire/driver faults, not just synthetic errors returned after Commit.
Regression cases cover
changed-input deferral, unsafe changed identities and file/unknown policy modes. No Olares deployment, anonymous status
endpoint, outbound telemetry or image publishing is part of this implementation.


### Headscale user display names

New users are created with Headscale `displayName` set to the LLDAP account `id`
(the login name, not the mutable LLDAP nickname). UUID mode retains
`name = u-<LLDAP UUID>`; numeric user IDs and device ownership are unchanged.
Existing users are left untouched, even when their display name is empty.
This uses the existing Headscale create API; no server changes are required.

To fill an existing user's empty display name once, run the following in the
Headscale PostgreSQL database, replacing both placeholders with a verified
LLDAP UUID and its corresponding account `id`:

```sql
UPDATE users
SET display_name = '<LLDAP account id>'
WHERE name = 'u-<LLDAP UUID>'
  AND deleted_at IS NULL
  AND (display_name IS NULL OR display_name = '')
RETURNING id, name, display_name;
```

This statement updates only `display_name`; user IDs, UUID names, nodes and keys
are not modified. It can be repeated safely and does not overwrite existing
nonempty display names.
