# Aikiri Network ~ ledger

The Aikiri Network's own chain: the original source of truth for sealed outcomes, witnessed by Base (Chii's own contract) and Bitcoin (OpenTimestamps), and approved block by block with a key only she holds, never in CI: today a passphrase-encrypted file on her Mac, with the Secure Enclave as the upgrade path (`docs/setup.md` §7). One validator for now. Members become validators later by signing each other's blocks.

Author: Angeline S. Viray. Working name only.

## Invariants

- Only roots, hashes, and signatures go in a block. Never content, and since v2 never a path either.
- A receipt never depends on a single chain to be believed.
- Nobody's accountability is on Chii's ledger. Every member stamps their own.
- Revocations are sealed like everything else.
- Append-only. Nothing is rewritten.
- No token, ever.

Several of these were aspirations rather than facts in v1. What closed the gap is in `docs/` and in the [security review](https://github.com/chiibitsu/aikiri-network/blob/main/docs/approval.md).

## Three factors, three holders

| factor | where it lives | what it alone can do |
|---|---|---|
| validator key | GitHub environment `ledger` | sign a block nobody approved: refused |
| wallet key | GitHub environment `ledger` | anchor a hash nobody approved: refused |
| approval key | passphrase-encrypted file on the Mac, outside the repo | nothing on its own |

A block needs all three. Holding the two automated keys is not consent, because the witnesses stamp whatever they are given: they prove time and order, never approval. See `docs/approval.md`.

## Layout

- `aikiri_ledger/canonical.py` ~ canonical bytes, domain separation, closed schemas
- `aikiri_ledger/chain.py` ~ block format, append-only store, sealed-request consumption
- `aikiri_ledger/approval.py` ~ P-256 approval from a registered device
- `aikiri_ledger/request.py` ~ the sealed request: one root, one nonce, consumed once
- `aikiri_ledger/seal.py` ~ `seal <document> <id> <sha256>`: a client's agreement or invoice by its hash, then the report to the app; see `docs/sealing.md`
- `aikiri_ledger/cohort.py` ~ a certificate cohort's Merkle root (RFC 9162 shape, domain-separated) and one proof per certificate; see `docs/certificates.md`
- `aikiri_ledger/trust.py` ~ where the verifier's expectations come from
- `aikiri_ledger/verify.py` ~ the four states
- `aikiri_ledger/witness.py` ~ Base contract, RPC quorum, Bitcoin proofs (`ots` stamps and upgrades them; verify reads them)
- `contracts/AikiriLedger.sol` ~ owner-only anchor, sequential, no re-anchoring
- `ledger/` ~ `blocks/`, `proofs/`, `requests/`, `certs/` (certificate proofs, hashes only), `HEAD`, `config.json`, `deploy.json`
- `aikiri_ledger/softkey.py` ~ the approval key: P-256, passphrase-encrypted, never in CI
- `tools/approve/` ~ a Secure Enclave signer that macOS will not run as a CLI tool; see `docs/setup.md` §7
- `tests/vectors/` ~ golden bytes and hashes, checked on Linux across Python 3.11–3.13 and on macOS with 3.11

## Block (v2, from block 2)

```json
{"v": 2, "index": 2, "timestamp": "2026-09-03T00:00:00+08:00", "prev_hash": "…",
 "roots": [{"kind": "journal", "sha256": "…"}], "nonce": "…",
 "approval": {"device": "mac", "pubkey": "04…", "sig": "30…"},
 "validator": "…", "signature": "…", "hash": "…"}
```

`hash = sha256("aikiri-ledger/block/v2\n" + canonical)`, where canonical is JSON with sorted keys, no whitespace, ASCII-escaped, no NaN, excluding `signature` and `hash`. The approval is inside the hashed bytes, so it cannot be stripped.

Blocks 0 and 1 predate this format. They are v1, they are anchored, their bytes are frozen, and they verify only against hashes pinned in an external trust anchor. A v1-shaped block anywhere else is refused.

## Verification has four states

```
INVALID
VALID LOCALLY — NOT WITNESSED
BASE VERIFIED — BITCOIN PENDING
FULLY VERIFIED
```

There is no grace window. A block that is written but not yet anchored leaves the ledger at `VALID LOCALLY`, which is the honest thing to say about it. Only the top state may be called verified. Verify reads each Bitcoin proof (`.ots`) itself: it must be a proof of that block's hash, and one that names a Bitcoin block is checked against that block's header. The header comes from your Bitcoin node (the one `~/.bitcoin/bitcoin.conf` names) or, when no node answers, from both mempool.space and blockstream.info: they must give the same header, and it must hash to the block they name and carry Bitcoin's proof of work. `--no-public-bitcoin` turns the public sources off. All Bitcoin lookups in one run share a 60-second limit. Where no header can be had, the report says the proof was not checked and the ledger goes no higher than `BASE VERIFIED — BITCOIN PENDING`. Verify asks no calendar; a proof not yet in a Bitcoin block is pending.

```
aikiri-ledger --trust ~/aikiri-trust.json verify --rpc <a> --rpc <b> --rpc <c>
```

Several RPCs are read at a common finalized block. A majority must answer and they must agree; disagreement is never success. A trust file loaded from inside this repository is labelled `repo` and capped at `VALID LOCALLY`, because a verifier that reads its expectations from the thing it is checking proves nothing.

## Writing a block

```
# from the aikiri-network checkout ~ only the hash travels
aikiri-ledger request ../aikiri-garden/03_human/journal/decision-journal.md \
    --kind journal --out ledger/requests/next.json
aikiri-ledger approve ledger/requests/next.json        # passphrase
git add ledger/requests/next.json && git commit -m "Request block N" && git push
```

## Sealing a client's document

```
aikiri-ledger seal invoice <record id> <sha256>     # also: agreement; seal-acceptance = seal agreement
```

The line the app posts ends in `--push`: it writes the request, asks your passphrase, commits and pushes it. After your approval in GitHub, `block.yml` writes the block and reports it to the app by fingerprint (`report-block`). The record id never reaches the ledger. Command and contract: `docs/sealing.md`.

## Sealing a certificate cohort

```
aikiri-ledger cohort seal <fingerprints.txt> --push
aikiri-ledger --trust ~/aikiri-trust.json cohort verify <proof.json | record.json | payload>
aikiri-ledger --trust ~/aikiri-trust.json cohort revoke <proof.json> --push
```

A whole cohort's certificates in one block. The root is the Merkle root of their fingerprints (kind `cert-cohort`). Each certificate's proof goes to `ledger/certs/<fingerprint>.json`, pushed with the request: one paste, one passphrase, one approval, as for `seal`. Revoking one certificate seals its fingerprint as a `revocation` and writes `ledger/certs/revoked/<fingerprint>.json`. Only fingerprints ever reach this repository; the certificate records stay with the issuer and the holder. The record format, the proof format and the tree are in `docs/certificates.md`.

## Run

```
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock
pip freeze > "${TMPDIR:-/tmp}/aikiri-locked.txt"
pip install -c "${TMPDIR:-/tmp}/aikiri-locked.txt" pytest pyyaml "web3[tester]"
pip install --no-deps -e .
python -m pytest -q
```

The same install `ci.yml` runs: the lock by hash, then the test tools held to it, then this package. The tests check it: run them after a plain `pip install -e ".[dev,bitcoin]"` and `test_the_tests_run_the_versions_the_lock_pins` goes red, naming every package whose version differs from `requirements.lock`. Use a fresh virtualenv, since packages already installed at other versions count too.

solc 0.8.26 is pinned by checksum. If the download is blocked, place `solc-static-linux` from the ethereum/solidity v0.8.26 release at `~/.solcx/solc-v0.8.26`; it must hash to `d5f23436f443edb85d8e76906d12f0a86ce0490e7663a9e608efeb7a93f149ef`.

## Workflows

- `ci.yml` ~ tests on Linux, Python 3.11, 3.12, 3.13, on every push to `main` and every pull request that is not a draft. One macOS job (Python 3.11) checks the golden bytes on a second platform and that the Secure Enclave signer compiles: once a week and on demand, and on a pull request only when a file those checks read changes.
- `block.yml` ~ runs when a sealed request lands on `main`: write, anchor, stamp, commit, verify. A failed stamp does not stop the commit; nightly stamps it.
- `nightly.yml` ~ upgrade Bitcoin proofs, stamp any block with no `.ots` yet, and report
  the state. Writes no blocks, and proposes any new proof as a pull request rather
  than pushing it.
- `deploy.yml`, `genesis.yml` ~ ran once each; both refuse to run again.
- `alerts.yml` ~ Telegram messages about this repository's runs on `main` (never a fork's or a branch's): when a block run is requested, and so waits for your approval, and when a run of block, nightly, tests, deploy or genesis fails or is cancelled. `block.yml` itself is not touched. Needs `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` as secrets of an `alerts` environment (Settings → Environments), limited to `main`, with no required reviewer; without them nothing is sent. Run it by hand (Actions → alerts → Run workflow) to send a test message; that run is red until both secrets are set, and says Telegram's reason if Telegram refuses.

Every action is SHA-pinned, dependencies are hash-pinned, and the keys live in a GitHub environment with a required reviewer. Setup is in `docs/setup.md`.

## On chain

- Contract [`0x15eFF43a5CFA703215fAa943D42168aF5a7A6a9e`](https://basescan.org/address/0x15eff43a5cfa703215faa943d42168af5a7a6a9e) on Base (chainId 8453), source verified.
- Genesis `73715608c05be3f134036de0f5a1606b348098e2bebf34c8102680be08650ea8`.

## Not in v1

Members, witness ring, L3, acceptance links, legacy rules, key rotation, any UI beyond the CLI, any token.
