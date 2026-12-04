# GRIP — Decision Chain

A public, order-evident record of the decisions [GRIP](https://github.com/CodeTonight-SA/GRIP)'s
AI shipped to its own codebase — and a way for anyone to check that the record hasn't been
tampered with.

**Live view:** https://codetonight.co.za/grip-decision-chain/

## What's in it

[`idr-public.jsonl`](./idr-public.jsonl) — one row per shipped commit:

```json
{"sha": "...", "subject": "feat(precog): P6 — warm-start reads signed context-chain", "ts": "2026-06-10T11:12:51+02:00", "prev_sha": "..."}
```

Four fields, by construction — the commit hash, its one-line subject, its timestamp, and the
hash of the entry before it. **No code, no diffs, no file paths, no client data.** It's an
allowlist, not a redaction: nothing else can leak because nothing else is ever written.

## What it proves

`prev_sha` links every row to the one before it, so the file is **order-evident**: removing or
reordering any entry leaves a visible gap. It proves **order integrity and append-history** —
the decisions are real commits, in the order they happened, with nothing quietly dropped.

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

Rows are appended by [`lib/idr_public_emitter.py`](https://github.com/CodeTonight-SA/GRIP) in the
GRIP repo (idempotent by sha — a commit is never recorded twice), then synced here. The chain
only ever grows; it is never rewritten.

## How it stays anchored

The chain is committed to Bitcoin in **cumulative batches** via OpenTimestamps. Batch K anchors
the RFC-6962 Merkle root over the first K raw lines of `idr-public.jsonl`, so the root is
recomputable by anyone from the public file alone. A GitHub Actions pipeline in this repo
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
replaced by the redaction shield (`[PERSON-n]` tokens) after they were anchored.
Such a row carries `leaf_sha256`: the RFC 6962 leaf hash, `SHA-256(0x00 || the
exact pre-redaction line)`. `verify.js`, `verify-anchors.js` and `scripts/anchor.py`
use that value as the row's leaf when it is present and hash the served bytes
otherwise, so every published anchor still recomputes from this file without
the redacted text. A redacted row cannot hide: its `sha`, `prev_sha`, `ts` and
position are unchanged, and the token is visible in the subject. What the field
does not let you do is verify the redacted words themselves — by design.
