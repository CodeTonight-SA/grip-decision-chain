# GRIP — Decision Chain

A public, order-evident record of the decisions [GRIP](https://github.com/grip-platform/GRIP)'s
AI shipped to its own codebase — and a way for anyone to check that record
against its Bitcoin anchors.

**Live view:** https://codetonight.co.za/grip-decision-chain/

## What's in it

[`idr-public.jsonl`](./idr-public.jsonl) — one row per shipped commit:

```json
{"sha": "...", "subject": "feat(precog): P6 — warm-start reads signed context-chain", "ts": "2026-06-10T11:12:51+02:00", "prev_sha": "..."}
```

Every row has four fields: the commit hash, its one-line subject, its timestamp, and the hash
of the entry before it. All rows after the first 53 add four plain-language fields: `what`, `why`, `how` and `when`.
A row whose text was replaced after its anchor also carries `leaf_sha256`.
**No source files and no diffs.**

The fields are an allowlist, but their text comes from commit messages. So a row can name a
file, and some rows named a person or a personal matter. That text has been replaced since:
see [Redacted rows and the anchors](#redacted-rows-and-the-anchors-2026-09-22) below.

## What it proves

`prev_sha` links every row to the one before it, and each Bitcoin anchor commits to the leaf
hashes of the first rows of the file. So the file is **order-evident**: removing or reordering
an anchored row changes a root, and the anchor check fails. A change to an anchored row's text
fails the same check, with one exception. A row that carries `leaf_sha256` is checked by that
stored hash of its original line, so the checks do not cover its present text (see
[Redacted rows and the anchors](#redacted-rows-and-the-anchors-2026-09-22) below). The checks
also do not show that every commit was recorded.

It is **not** an independent cryptographic signature. GRIP's source has been public since
26 November 2026, at [grip-platform/GRIP](https://github.com/grip-platform/GRIP). It was published
from a clean history, so an outsider still cannot confirm each of these hashes against it. The
chain lets you confirm that it is internally consistent and unbroken.

## Verify it yourself

No dependencies:

```bash
curl -sLO https://codetonight.co.za/grip-decision-chain/idr-public.jsonl
curl -sLO https://codetonight.co.za/grip-decision-chain/verify.js
mkdir -p anchors
curl -sLO --output-dir anchors https://codetonight.co.za/grip-decision-chain/anchors/latest.json
node verify.js idr-public.jsonl
# → links OK · root <hex> · anchor OK — matches published anchor root   (exit 0)
# → chain BROKEN at entry K / ANCHOR MISMATCH                            (exit 1)
```

`verify.js` walks every prev-hash link (internal consistency), recomputes the chain's RFC-6962
Merkle root (real cryptography, from the public bytes alone), and — when the anchors file is
beside the chain — checks the anchored prefix against the published anchor root. It does not
check the Bitcoin attestation itself; the OTS proof is what attests that root in Bitcoin, and
you check it separately, as shown below. Without the anchors file, verify.js says plainly
that the cryptographic comparison was skipped.

To verify the Bitcoin anchors too, clone the repository, because the check reads every anchor
manifest and proof:

```bash
git clone --depth 1 https://github.com/CodeTonight-SA/grip-decision-chain && cd grip-decision-chain
node verify-anchors.js idr-public.jsonl anchors
# → chain OK · anchors OK — every anchor root recomputes from the public chain
```

Or open the [live view](https://codetonight.co.za/grip-decision-chain/) — the same check
runs in your browser on load, and you can paste [`verify.js`](./verify.js) into the console to
re-run it against the loaded chain.

## How it stays current

Rows are appended by [`lib/idr_public_emitter.py`](https://github.com/grip-platform/GRIP/blob/main/lib/idr_public_emitter.py) in the
GRIP repo (idempotent by sha — a commit is never recorded twice), then synced here. On
17 December 2026 all 29 anchors recomputed from the file, and the newest row was dated
24 November 2026. Some rows have had text replaced after they were anchored, and each of those
keeps the hash of its original line (see
[Redacted rows and the anchors](#redacted-rows-and-the-anchors-2026-09-22) below).

## How it stays anchored

The chain is committed to Bitcoin in **cumulative batches** via OpenTimestamps. Batch K anchors
the RFC-6962 Merkle root over the leaf hashes of the first K rows of `idr-public.jsonl`. A
row's leaf hash is the hash of its line, or its stored `leaf_sha256` when it has one (see
below). So anyone can recompute the root from the public file alone. A GitHub Actions pipeline in this repo
(`.github/workflows/anchor.yml` + `scripts/anchor.py`):

- **stamps** a new batch when >= 25 entries accumulate since the last anchor (or after 24 h of
  staleness), submitting the manifest to the public OTS calendar servers — no keys, no credentials;
- **upgrades** pending proofs to Bitcoin attestations (usually within hours) and records the
  confirmed block only after >= 2 independent block explorers agree **exactly** with the proof's
  computed root — a confirmation is never fabricated;
- **publishes** everything here: `anchors/anchor-manifest-<K>.json` + its `.ots` proof,
  `anchors/state.json` (full history) and `anchors/latest.json` (what the live page shows).

The first anchor (rows 1–501, root `0bba0792…a7f1bcb4`) was stamped 2026-07-06 and confirmed in
Bitcoin block **956992** (2026-07-07). Every later batch extends the coverage; the live page shows
the newest confirmed block and any pending batch. Check any proof against Bitcoin with the
reference client (`pip install opentimestamps-client`) and a block explorer:

```bash
ots info anchors/anchor-manifest-3996.json.ots
# → BitcoinBlockHeaderAttestation(977388) and, on the next line, that block's Merkle root
```

The Merkle root must be the one that https://mempool.space/block/977388, or any other explorer,
shows for that block. If you run a Bitcoin node, `ots verify` does the same check in one step.

---

*GRIP — General Reasoning & Intelligence Platform. This is GRIP dogfooding its own decision-record
mechanism on itself: why did the AI do this, visibly.*

## Redacted rows and the anchors (2026-09-22)

Some rows of `idr-public.jsonl` have had a person's name or a personal matter
replaced by the redaction shield after they were anchored. A marker such as `[redacted]` or
`[PERSON-n]` usually shows where the text was.
Such a row carries `leaf_sha256`: the RFC 6962 leaf hash, `SHA-256(0x00 || the
exact pre-redaction line)`. `verify.js`, `verify-anchors.js` and `scripts/anchor.py`
use that value as the row's leaf when it is present and hash the served bytes
otherwise, so every published anchor still recomputes from this file without
the redacted text. A redacted row is visible as one: it keeps its place in the file, and
it carries `leaf_sha256`. On 17 December 2026 none of the 199 rows with that field still hashed
to its stored value, so each was changed after its anchor. The checks do not cover the present
text of such a row. What the field
does not let you do is verify the redacted words themselves — by design.

A row that was redacted before its first anchor shows a marker and carries no `leaf_sha256`:
its anchored bytes are the redacted ones.
