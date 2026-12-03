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
