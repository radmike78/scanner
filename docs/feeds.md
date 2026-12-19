# Keeping the data current
For the separate encrypted storage proposal, reader constraints, capacity calculation and required independent approvals, see [Grype storage review](grype-storage-review.md).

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

## Private offline transfer of the Trivy and Grype regression snapshots

This Linux workflow uses the two archives approved in
`internal/advisoryfixture/feeds.json`. Keep the checkout, public key and
rollback state under separate trusted administration. Use the same approved
revision on both systems. A newer database needs a reviewed pin update.
The operator needs Python 3.11+, OpenSSL 3 and local storage supporting
directory locks, hard links and durable rename. Use one writer and private
0700 directories on an encrypted filesystem.

On the connected preparation host, stage only the reviewed pins in a fresh
directory. The preparation command verifies them and emits a deterministic
unsigned krino.feeds/v1 manifest.

```sh
umask 077
mkdir "$MEDIA"
python3 -B scripts/feed_lock.py stage "$MEDIA" --check-parent
python3 -B scripts/offline_feeds.py prepare "$MEDIA"
```

After independent approval have the designated signer sign the exact bytes
of krino-feeds.json with Ed25519. Transfer the two content-addressed archives,
the manifest and its raw 64-byte krino-feeds.json.sig on approved media.
Provision the trusted PEM public key separately. Do not copy a private key
or trust a public key from the delivery. No redistribution is authorized.

On the disconnected host, use initialize only for a new independently
approved store. Use update on all subsequent deliveries.

```sh
umask 077
mkdir "$STORE"
python3 -B scripts/offline_feeds.py initialize "$STORE" --source "$MEDIA" --key "$TRUSTED_PUBLIC"
python3 -B scripts/offline_feeds.py active "$STORE" --key "$TRUSTED_PUBLIC"
# After the next approved checkout and delivery
For the separate encrypted storage proposal, reader constraints, capacity calculation and required independent approvals, see [Grype storage review](grype-storage-review.md).
python3 -B scripts/offline_feeds.py update "$STORE" --source "$NEXT" --key "$TRUSTED_PUBLIC"
```

Before every use check the exit status of active. It verifies the signed
record, current pin set, expiry and file hashes without network access.
Only on success use the returned filenames in the private store. A failed
transfer can leave unreferenced verified objects. Do not select them by
directory listing. Preserve the previous record, archive and approved
checkout independently. If the store is lost or the key changes, compare
with those independent records before an administrator provisions a new
store. Local version checks alone cannot detect replacement of the entire
store and trusted checkout. Monitor free space and time synchronization.

Private CI uses a temporary test key before the fixed metadata comparison.
Production signer custody, Cosign integration, broader content distribution
and live scanner acceptance remain open.

## Review an oversized regression candidate

The Dec 17 Anchore v6.1.11 archive matched the SHA-256 in its HTTPS listing. It occupied 241,821,287 bytes compressed and 3,210,462,720 bytes expanded. This exceeds the active compressed limit of 230,000,000 and leaves under 11 MiB below 3 GiB expanded. Keep the approved v6.1.10 pin until its exclusive expiry. Never override a cutoff or use a public fixture as customer intelligence.

For offline review use a quota-limited private TMPDIR with room for a second compressed copy, GNU timeout, Linux and zstd. Supply a separately verified listing digest. The reader bounds the zstd window at 128 MiB, streams one regular database member and checks padding without extracting files. Budget additional process memory, page cache and a 90-second decode. A successful measurement does not validate database internals or authorize installation.

```sh
python3 -B scripts/review_grype.py "$ARCHIVE" "$REVIEWED_SHA256" --compressed 250000000 --expanded 3221225472
python3 -B -m unittest discover -s scripts -p test_review_grype.py
```

These are hard review ceilings. Active ingestion limits are unchanged. Require separate schema/reader compatibility, integrity, concurrent disk and memory budgets including previous snapshot, rollback copy and import scratch, and private offline regression before proposing a change. The existing maintenance timer evaluates Trivy and Grype clocks separately within 12 hours of expiry. Require matching publisher and mirror identities and embedded metadata for Trivy. If unchanged, wait for the next verified publication and fail closed at expiry.

On 2026-12-19 the due-source review matched Trivy publisher and mirror digests, verified the 156,397,047-byte archive and embedded metadata, and rechecked the retained Grype archive. Trivy expires 2026-12-19 19:11:35 UTC. Grype v6.1.10 expires 2026-12-21 06:19:50 UTC. These are public regression inputs only.

Anchore's 2026-12-18 listing advertised v6.1.11. The bounded review matched SHA-256 `ff36e34971d94f59e55c7337517390d21f25e04757d4550aa7e572b74ec064e3` and measured 242,295,689 compressed bytes and 3,216,770,560 expanded bytes including tar framing in a private temporary filesystem. The candidate exceeds the active compressed ceiling by 12,295,689 bytes and differs from the approved schema. It was discarded. Do not relax the reader or promote this candidate. At expiry leave that regression provider blocked pending compatible media and independent storage, rollback and reader validation.

### Read-only resource comparison on 2026-12-19 UTC

A separate, bounded lab review streamed each pin through the archive checks and opened the sole database immutable and read-only with SQLite 3.53.1. Extension loading and trusted schema were disabled. The file limit was 3 GiB, process address limit 512 MiB and SQLite page cache 32 MiB. This was a storage review only.

| Version | Compressed bytes | SQLite file bytes | Schema entries | quick_check | Elapsed s | CPU s |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| 6.1.10 | 221813728 | 2924519424 | 30 | ok | 20.84 | 28.82 |
| 6.1.11 | 242295689 | 3216769024 | 31 | ok | 20.31 | 28.45 |

CPU includes children. Newer run peak RSS was 47,796 KiB for the parent and 134,912 KiB for the largest child, excluding tmpfs storage. These are review measurements only. The candidate exceeds the active compressed limit by 12,295,689 bytes and the two schema fingerprints differ. Both SQLite files exceed the separate 2 GiB live worker pin limit. **Do not activate either in that worker.** Preserve the separate regression path. Require publisher authentication, freshness, schema and reader compatibility, independently reviewed quotas for transfer, staging, concurrent use and restoration, plus isolated runtime tests before changing any limit or pin.
