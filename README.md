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

## UUID identity

Headscale users managed by the wrapper are named `u-<lldap-uuid>`. Set
`LLDAP_READONLY_URL` for directory synchronization. Full directory snapshots
must include LLDAP's built-in `admin`, which the wrapper skips during sync.

`GET /readyz` returns 200 as soon as the HTTP server can answer requests.
It does not report directory availability, NATS connectivity or write access.
The wrapper retries initial synchronization in the background and opens the
identity write gate once it validates an LLDAP snapshot and successfully reads
the Headscale user list. No restart is required. Later sync failures do not
close the gate.

While the gate is closed, user writes, per-user key issuance on port 9000 and
internal policy writes return 503. System enrollment via
`POST /bootstrap/tailscale-authkey` works independently of LLDAP readiness.
The wrapper verifies the `os-network:tailscale` ServiceAccount token for the
`headscale-bootstrap` audience and requests a single-use key valid for five
minutes with the fixed `tag:olares` tag and no user binding.

At startup and on subsequent full reconciliations, the wrapper logs one
warning per batch of unmanaged Headscale names, including `admin`. It leaves
these accounts, their nodes and policy references intact while reconciling
UUID users. It does not migrate old login-based identities. A UUID account
can therefore coexist with an old account for the same person.

Skipping an account does not revoke network access. Its nodes may still reach
the tailnet wherever the existing policy permits. If the policy references
an unmapped account, policy translation fails even when `/readyz` returns 200.
An operator must correct or remove the reference to restore affected APIs.

NATS callbacks process directory changes only. They do not scan
Headscale for extra accounts. A restart always runs startup validation again.

LLDAP does not support changing a login ID. Forcing a rename while keeping
the same UUID can cause NATS synchronization to revoke that identity and
delete its devices and policy references.

Each request still authenticates independently. UUID sessions validate token
issuance against the current account creation time.

UUID directory fetch/parse/validation failures, including an invalid account
creation timestamp, return 503 from authentication middleware and the preauthkey
endpoint. Invalid sessions, absent accounts and tokens issued at or before account
creation return 401. Token-verification transport failures,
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

LLDAP is the source of truth for revocation. A missing built-in `admin`,
an invalid or duplicate login ID, or a missing, malformed or duplicate UUID
on a regular account rejects the entire directory snapshot before any writes.
Skipping a directory entry could cause the wrapper to revoke an existing
Headscale user and delete their devices by mistake.

After validation, a rejected snapshot stops that round of full reconciliation
without closing the gate. An invalid incremental change can also delay other
changes in the same batch until the SDK retries successfully.

The SDK used by builds is `third_party/lldap-clients-go`, unchanged by this work.
Its timer starts after consumer setup; there is no independent fallback while
setup/restart is blocked. UUID/creation-time-only changes are ignored by the SDK
diff. A missed same-name recreation is not guaranteed to be repaired by later
events or the timer; restart performs a full reconciliation. No custom SDK
callbacks or historical identity database are introduced.

### Headscale user display names

New users are created with Headscale `displayName` set to the LLDAP account `id`
(the login name, not the mutable LLDAP nickname). Headscale retains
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
