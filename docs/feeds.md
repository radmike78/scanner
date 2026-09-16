# Keeping the data current

Source: [`pkg/feed`](../pkg/feed). `krino feeds --bundle FILE`,
`krino feeds --due`, `krino triage --fail-on-stale`, `krino reeval --store DIR`.

Stale vulnerability data fails silently. The scan runs, the report looks
completely normal, and the advisory that would have mattered simply is not in
the database. Nothing about the output tells you that — which is why freshness
here is modelled state that travels with every scan, not a cron job someone
hopes is running.

## Per-source cadence, because averaging is wrong

A malicious npm package is dangerous for hours. Microsoft ships on Patch Tuesday
but also out of band. EPSS rescores daily. Red Hat publishes continuously. One
global "update every 24h" is simultaneously too slow for the first and pointless
for the last, so every source carries its own check interval and its own
staleness budget:

| Source | Check | Stale after | Why |
| --- | --- | --- | --- |
| OSSF malicious packages | 30m | 12h | the useful response window is hours |
| Red Hat CSAF/VEX | 1h | 2d | incremental via `changes.csv`; authoritative for RHEL/UBI/OpenShift |
| OSV.dev | 1h | 1d | per-ecosystem archives with ETag |
| GHSA | 1h | 1d | language ecosystems |
| CISA KEV | 2h | 2d | a KEV addition promotes findings to act_now immediately |
| NVD | 2h | 7d | fallback only; unkeyed sync is rate-limited into hours |
| MSRC | 6h | 2d | monthly cadence, but out-of-band fixes cannot wait a month |
| EPSS | 6h | 3d | rescored daily; ranking input only |
| Alpine / Debian / Ubuntu / Wolfi / Go | 6h | 2–3d | vendor advisories |
| SUSE / Amazon | 12h | 3d | slower publication |
| EOL data | 24h | 14d | changes on a release-schedule timescale |

## Four states, and one of them is not "old"

`fresh` → within budget. `aging` → past due for a check, still trustworthy,
visible but not blocking. `stale` → past its staleness budget; reports say so
and `--fail-on-stale` fails the pipeline. `never_synced` → **the dangerous one**:
a source that has never synced means every ecosystem it covers is *unscanned*,
which a naive implementation happily reports as clean. It is always blocking and
the message says so in those words.

## Update mechanics

- **Incremental where the source supports it** — Red Hat's `changes.csv`, NVD
  2.0's `lastModStartDate`, ETag/`If-Modified-Since` on OSV archives. Sources
  that only offer full downloads are polled less aggressively, by design.
- **Exponential backoff on failure, capped at 6 hours.** A feed that is down
  must not become a tight retry loop against someone else's infrastructure, and
  a feed that broke last week must not stay broken forever because the backoff
  ran away. `Due()` returns work most-overdue first.
- **Atomic swap and rollback.** A database bundle is built, verified and then
  swapped in. A partial or corrupt bundle never becomes the live database, and
  the previous one stays until the new one is proven loadable.
- **Signed bundles.** Published database bundles are signed (sigstore/cosign)
  and verified on import. This is a supply chain feeding a security tool; an
  unsigned blob is not acceptable.
- **Air-gapped export/import.** The same signed bundle is the offline path, so
  a disconnected OpenShift cluster gets the same data by sneakernet rather than
  a second code path.

## Freshness travels with the results

Each scan bundle records the `feed.State` it was matched against, including the
snapshot identifier. Three things fall out of that:

1. Reports state how current the data is, next to the finding counts.
2. A scan is **reproducible** — the same inputs and the same snapshots give the
   same findings, which matters for compliance evidence and for arguing with a
   vendor about a false positive.
3. "Why did this appear today?" is answerable as a feed diff rather than a
   shrug, which is also what supplies `FirstSeen` to the consensus engine's
   feed-lag adjudication ([consensus.md](consensus.md)).

### A snapshot is content, not a timestamp

The snapshot recorded against a result is a digest of the advisories that were
parsed — each record's ID and modified date — not of the archive that carried
them or the moment it was downloaded. OSV regenerates its archives on a
schedule, so their bytes differ whether or not any advisory changed; a timestamp
or an archive digest would make every poll look like new data. That distinction
is what lets [`pkg/reeval`](../pkg/reeval) re-match on change instead of on a
cron — see [mythos.md](mythos.md).

### A source is as fresh as its stalest scope

Sources that publish per-ecosystem carry a `Scope` alongside the source ID, and
freshness folds them to the least healthy one. Taking whichever scope happened
to be last in the list would report a failed Alpine sync as fresh because the
Debian archive succeeded after it, and a source is due for a check as soon as
any one of its scopes is.

## What this does not do yet

The updater daemon itself — the thing that actually fetches, verifies and swaps
— is not implemented here. What exists is the source registry, the freshness
model, the scheduling logic and the reporting integration, which is the part the
rest of the system depends on and the part that is easy to get quietly wrong.
