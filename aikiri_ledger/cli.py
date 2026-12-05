"""aikiri-ledger.

  keygen                    create the validator key, outside any repository
  approve-keygen            create the approval key, encrypted with a passphrase
  approve <request>         approve a sealed request, passphrase required
  init                      write block 0
  enroll                    register an approval device in a trust file
  request <path>            vault side: the payload a device is asked to approve
  check-request <path>      verify a sealed request before it is pushed
  seal <document> <id> <sha256>
                            a client document (agreement, invoice) by its hash:
                            request it, or once it is in a block, report it to
                            the app (--report or AIKIRI_SEAL_URL). See docs/sealing.md
  seal-acceptance <id> <sha256>
                            the same as `seal agreement`
                            (--push: also approve it, commit and push it)
  cohort build <file> --out <dir>
                            a certificate cohort's Merkle root, and one proof per
                            certificate; writes no request. See docs/certificates.md
  cohort seal <file>        request the one block that seals the cohort's root, and
                            write each proof to ledger/certs/ naming that block
                            (--push: approve, commit and push them together)
  cohort verify <proof | record | payload>
                            VALID, REVOKED, NOT FOUND or INVALID
  cohort revoke <proof>     request the block that revokes that one certificate, and
                            write ledger/certs/revoked/<fingerprint>.json (--push)
  report-block <index>      tell the app about the client documents a block seals,
                            by fingerprint alone (block.yml runs it; AIKIRI_SEAL_URL,
                            AIKIRI_SEAL_SECRET)
  block                     write the block a sealed request approves
  witness <index>           anchor on Base, stamp on Bitcoin (a failed stamp waits for `stamp`)
  reconcile                 finish anchors whose receipt was never seen
  upgrade                   fetch what the calendars have for pending Bitcoin proofs
  stamp                     stamp on Bitcoin every block with no .ots yet; a good
                            .ots.bak is put back instead, a bad one blocks it
  proof-status <index>      what the block's Bitcoin proof file is, in one line
                            (its digest only: `verify` is what checks a proof)
  verify                    report one of four states
  deploy                    deploy the contract (once)

Keys come from the environment first, then from ~/.aikiri. Never from the repo.
  AIKIRI_VALIDATOR_KEY   ed25519 seed        fallback ~/.aikiri/chii.key
  BASE_PRIVATE_KEY       wallet key          fallback ~/.aikiri/base.env
The approval key is never in CI or in the repo: today one passphrase-encrypted
file on Chii's Mac (approve-keygen), the Secure Enclave being the upgrade path.
See docs/setup.md §7.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from .approval import ApprovalKey, verify_approval
from .canonical import canonical_bytes, loads_strict
from .chain import (Ledger, VALIDATOR_KEY_ENV, key_from_env, load_key, new_key, save_key,
                    sha256_file)
from .errors import SchemaError, TrustError
from .request import Request, new_nonce, parse_roots
from . import cohort
from . import seal as sealing
from . import softkey
from .trust import Trust
from .verify import State, verify_all, verify_chain
from .witness import (BASE_KEY_ENV, BaseWitness, BitcoinWitness, OtsError, QuorumBase, base_key_from_env,
                      compile_contract, find_deployment, receipt_cost, wait_for_code)

DEFAULT_KEYFILE = os.path.expanduser("~/.aikiri/chii.key")
DEFAULT_BASE_ENV = os.path.expanduser("~/.aikiri/base.env")
IN_CI = bool(os.environ.get("CI"))
REQUIRE = {"local": State.VALID_LOCALLY, "base": State.BASE_VERIFIED,
           "full": State.FULLY_VERIFIED}


def _in_worktree(path: Path) -> bool:
    path = path.expanduser().resolve()
    here = Path.cwd().resolve()
    root = next((d for d in [here, *here.parents] if (d / ".git").exists()), None)
    return root is not None and (root in path.parents or path.parent == root)


# An .ots that is empty, cut short or of another block's hash: reported, never
# stamped over or upgraded, since it may be the only trace of what happened.
_NOT_A_PROOF = "the .ots there is not a proof of this block; left as it is"
_BAD_BACKUP = ("the .ots.bak there is not a proof of this block, and no .ots beside it is one either; "
               "nothing moved or deleted")


def _cfg(ledger: Ledger) -> dict:
    p = ledger.root / "config.json"
    return loads_strict(p.read_text()) if p.exists() else {}


def _trust(args) -> Trust:
    path = getattr(args, "trust", None) or os.environ.get("AIKIRI_TRUST")
    if not path:
        return Trust.from_repo_defaults()
    return Trust.load(path, ledger_root=getattr(args, "ledger", None))


def _validator_key(keyfile: str, create: bool = False):
    sk = key_from_env()
    if sk is not None:
        return sk, f"env {VALIDATOR_KEY_ENV}"
    kf = Path(keyfile)
    if kf.exists():
        return load_key(kf), str(kf)
    if not create:
        raise SystemExit(f"no validator key: set {VALIDATOR_KEY_ENV} or run `aikiri-ledger keygen`")
    if IN_CI:
        raise SystemExit(f"refusing to generate a validator key inside CI; set the "
                         f"{VALIDATOR_KEY_ENV} secret from a key made on your own machine")
    sk = new_key()
    save_key(sk, kf)
    print(f"new validator key written to {kf} (never commit this)")
    return sk, str(kf)


def _base_key() -> str:
    k = base_key_from_env()
    if k:
        return k
    p = Path(DEFAULT_BASE_ENV)
    if p.exists():
        for line in p.read_text().splitlines():
            line = line.strip()
            if line.startswith(BASE_KEY_ENV + "="):
                v = line.split("=", 1)[1].strip().strip('"').strip("'")
                return v if v.startswith("0x") else "0x" + v
    raise SystemExit(f"no wallet key: set {BASE_KEY_ENV} or write it to {DEFAULT_BASE_ENV}")


def _w3(rpc: str, chain_id: int | None):
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider(rpc))
    if chain_id is not None and w3.eth.chain_id != chain_id:
        raise SystemExit(f"rpc {rpc} is chainId {w3.eth.chain_id}, expected {chain_id}; refusing")
    return w3


def _base_reader(cfg: dict, trust: Trust, rpcs: list[str], need_signer: bool):
    contract = trust.contract or cfg.get("contract")
    urls = rpcs or ([cfg["rpc"]] if cfg.get("rpc") else [])
    if not contract or not urls:
        return None
    abi = compile_contract()["abi"]
    pk = _base_key() if need_signer else None
    readers = [BaseWitness(_w3(u, trust.chain_id or cfg.get("chainId")), contract, abi,
                           account=cfg.get("account"), private_key=pk) for u in urls]
    if need_signer or len(readers) == 1:
        return readers[0]
    return QuorumBase(readers)


def _requests(ledger: Ledger) -> list[Path]:
    return sorted(ledger.requests_dir.glob("*.json")) if ledger.requests_dir.exists() else []


def build_parser() -> argparse.ArgumentParser:
    """Built apart from main() so a test can parse a command without running it."""
    ap = argparse.ArgumentParser(prog="aikiri-ledger")
    ap.add_argument("--ledger", default="ledger")
    ap.add_argument("--trust", default=None, help="path to an external trust anchor")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ak = sub.add_parser("approve-keygen")
    ak.add_argument("--device", default="mac")
    ak.add_argument("--keyfile", default=None)
    ap_ = sub.add_parser("approve"); ap_.add_argument("path")
    ap_.add_argument("--device", default="mac"); ap_.add_argument("--keyfile", default=None)
    ap_.add_argument("--out", default=None)

    k = sub.add_parser("keygen"); k.add_argument("--keyfile", default=DEFAULT_KEYFILE)
    k.add_argument("--show", action="store_true", help="print the seed once, to paste into a secret")
    sub.add_parser("init").add_argument("--keyfile", default=DEFAULT_KEYFILE)

    e = sub.add_parser("enroll"); e.add_argument("--device", required=True)
    e.add_argument("--pubkey", required=True); e.add_argument("--out", default="trust.json")

    r = sub.add_parser("request"); r.add_argument("path")
    r.add_argument("--kind", default="journal"); r.add_argument("--out", default=None)
    sub.add_parser("check-request").add_argument("path")

    for name in ("seal", "seal-acceptance"):
        s = sub.add_parser(name)
        if name == "seal":
            s.add_argument("document", choices=sorted(sealing.DOCUMENTS))
        s.add_argument("record_id"); s.add_argument("sha256")
        s.add_argument("--report", default=None, metavar="https://APP",
                       help=f"the app to tell once sealed (default: ${sealing.URL_ENV}); "
                            f"bearer from ${sealing.SECRET_ENV}")
        s.add_argument("--push", action="store_true",
                       help="also approve the request (passphrase), commit it and push it")
        s.add_argument("--device", default="mac"); s.add_argument("--keyfile", default=None)
    sub.add_parser("report-block").add_argument("index", type=int)

    c = sub.add_parser("cohort").add_subparsers(dest="cohort_cmd", required=True)
    for name in ("build", "seal"):
        cs = c.add_parser(name)
        cs.add_argument("fingerprints", help="a file of 64-hex certificate fingerprints, one per line")
        if name == "build":
            cs.add_argument("--out", required=True, help="the folder for root.txt and the proofs")
        else:
            cs.add_argument("--push", action="store_true",
                            help="also approve the request (passphrase), commit it and push it")
            cs.add_argument("--device", default="mac"); cs.add_argument("--keyfile", default=None)
    c.add_parser("verify").add_argument(
        "proof", help="a proof file, an issuer record (JSON file), or a certificate link's payload")
    cr = c.add_parser("revoke"); cr.add_argument("proof")
    cr.add_argument("--push", action="store_true",
                    help="also approve the request (passphrase), commit it and push it")
    cr.add_argument("--device", default="mac"); cr.add_argument("--keyfile", default=None)

    b = sub.add_parser("block"); b.add_argument("--keyfile", default=DEFAULT_KEYFILE)
    b.add_argument("--request", default=None)

    sub.add_parser("witness").add_argument("index", type=int)
    sub.add_parser("reconcile")
    sub.add_parser("upgrade")
    sub.add_parser("stamp")
    sub.add_parser("proof-status").add_argument("index", type=int)

    v = sub.add_parser("verify")
    v.add_argument("--rpc", action="append", default=[])
    v.add_argument("--offline", action="store_true", help="skip the witnesses entirely")
    v.add_argument("--require", choices=sorted(REQUIRE), default="full")
    v.add_argument("--no-public-bitcoin", action="store_true",
                   help="never ask mempool.space or blockstream.info for Bitcoin headers")

    d = sub.add_parser("deploy"); d.add_argument("--rpc", required=True)
    d.add_argument("--chain-id", type=int, default=8453)
    d.add_argument("--max-fee-eth", type=float, default=0.0005)
    d.add_argument("--adopt-only", action="store_true")

    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    L = Ledger(a.ledger)

    if a.cmd == "keygen":
        kf = Path(a.keyfile).expanduser()
        if kf.exists():
            raise SystemExit(f"{kf} already exists; refusing to overwrite a validator key")
        if _in_worktree(kf):
            raise SystemExit(f"refusing to write a key inside a git worktree ({kf}). "
                             f"Keys live outside the repository, in ~/.aikiri.")
        sk = new_key(); save_key(sk, kf)
        print(f"validator key written to {kf} (never commit this)")
        print(f"validator (public): {sk.verify_key.encode().hex()}")
        if a.show:
            print(f"{VALIDATOR_KEY_ENV}={sk.encode().hex()}")
            print("that line is now in your shell history; clear it when you are done")
        return 0

    if a.cmd == "approve-keygen":
        import getpass
        kf = Path(a.keyfile) if a.keyfile else softkey.default_path(a.device)
        if _in_worktree(kf):
            raise SystemExit(f"refusing to write an approval key inside a git worktree ({kf})")
        if kf.exists():
            raise SystemExit(f"{kf} already exists; refusing to overwrite an approval key")
        pw = getpass.getpass("passphrase for the approval key: ")
        if pw != getpass.getpass("again: "):
            raise SystemExit("the two passphrases do not match")
        if len(pw) < 12:
            raise SystemExit("use at least 12 characters; this passphrase is the only thing "
                             "between the key file and someone who copies it")
        pub = softkey.create(kf, a.device, pw)
        print(f"approval key written to {kf} (never commit this, and back it up: "
              f"lose it and no further block can be approved)")
        print(f"device:  {a.device}")
        print(f"pubkey:  {pub}")
        print()
        print("Register it, then publish the trust file outside this repository:")
        print(f"  aikiri-ledger enroll --device {a.device} --pubkey {pub} --out trust.json")
        return 0

    if a.cmd == "approve":
        _approve(Path(a.path), a.device, a.keyfile, Path(a.out) if a.out else None)
        return 0

    if a.cmd == "init":
        sk, source = _validator_key(a.keyfile, create=True)
        g = L.init(sk)
        print(f"genesis written: block 0 hash {g.hash}")
        print(f"validator (public): {g.validator}  [key from {source}]")
        return 0

    if a.cmd == "enroll":
        out = Path(a.out)
        trust = Trust.load(out) if out.exists() else Trust.from_repo_defaults()
        key = ApprovalKey(a.device, a.pubkey)
        trust.approval_keys = [k for k in trust.approval_keys if k.device != a.device] + [key]
        trust.source = "external-unsigned"
        trust.write(out)
        print(f"registered {a.device} in {out}")
        print(f"devices: {', '.join(k.device for k in trust.approval_keys)}")
        print("publish this file outside the repository; a copy kept beside the ledger "
              "is not an independent anchor")
        return 0

    if a.cmd == "request":
        trust = _trust(a)
        head = L.head()
        payload = Request.unsigned(index=head.index + 1, prev_hash=head.hash,
                                   roots=[{"kind": a.kind, "sha256": sha256_file(a.path)}],
                                   validator=trust.validator or L.head().validator,
                                   nonce=new_nonce())
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        if a.out:
            Path(a.out).write_text(text)
            print(f"unsigned request for block {payload['index']} written to {a.out}")
            print("approve it on your Mac: aikiri-ledger approve " + a.out)
        else:
            sys.stdout.write(text)
        return 0

    if a.cmd == "check-request":
        trust = _trust(a)
        req = Request.parse(Path(a.path).read_text())
        ok, why = req.verify(trust.approval_keys or None)
        print(f"index {req.index}  prev {req.prev_hash[:16]}…  {req.roots[0]['kind']} "
              f"{req.roots[0]['sha256'][:16]}…")
        print(f"approval: {'ok, ' + req.approval['device'] if ok else 'REFUSED: ' + why}")
        return 0 if ok else 1

    if a.cmd in ("seal", "seal-acceptance"):
        return _seal(a, L)

    if a.cmd == "report-block":
        return _report_block(a, L)

    if a.cmd == "cohort":
        return _cohort(a, L)

    if a.cmd == "block":
        trust = _trust(a)
        paths = [Path(a.request)] if a.request else _requests(L)
        if not paths:
            raise SystemExit(f"no sealed request in {L.requests_dir}/; a block is written only "
                             f"when Chii approves one on a registered device")
        if len(paths) > 1:
            raise SystemExit(f"{len(paths)} requests present; one block, one request. "
                             f"Leave exactly one: {', '.join(p.name for p in paths)}")
        req = Request.parse(paths[0].read_text())
        if not trust.approval_keys:
            raise SystemExit("no approval devices registered; run `aikiri-ledger enroll` and "
                             "supply the trust file with --trust")
        sk, _ = _validator_key(a.keyfile)
        blk = L.append_from_request(req, sk, registered=trust.approval_keys)
        print(f"block {blk.index} written: {blk.hash}")
        print(f"approved by {blk.approval['device']}")
        return 0

    if a.cmd == "witness":
        cfg = _cfg(L); trust = _trust(a)
        blk = L.read(a.index)
        base = _base_reader(cfg, trust, [], need_signer=True)
        if base:
            tx = L.anchor_with_marker(base, blk)
            print(f"Base: anchored block {blk.index} tx {tx}")
        else:
            print("Base: no rpc/contract configured; skipped")
        if BitcoinWitness.available():
            try:
                bw = BitcoinWitness(L)
                if not bw.settle_backup(blk):  # as `stamp` does: never stamp beside a backup
                    print(f"Bitcoin: block {blk.index}: {_BAD_BACKUP}, nothing stamped")
                elif bw.holds_proof(blk):
                    print(f"Bitcoin: block {blk.index} already has a proof")
                elif os.path.lexists(L.proof_path(blk.index, "hash.ots")):
                    print(f"Bitcoin: block {blk.index}: {_NOT_A_PROOF}")
                else:
                    # Not fatal: block.yml commits the block only after this, and the
                    # Base anchor above cannot be taken back. Nightly stamps any block
                    # that has no .ots.
                    try:
                        p = bw.stamp(blk)
                        print(f"Bitcoin: stamped block {blk.index} -> {p.name} (pending until upgraded)")
                    except (subprocess.CalledProcessError, OSError) as e:
                        print(f"Bitcoin: stamping block {blk.index} failed ({e}); "
                              f"nightly stamps any block that has no .ots")
            except (OtsError, OSError) as e:  # ots not running, or the folder not writable
                print(f"Bitcoin: could not check block {blk.index}'s proof file ({e}); "
                      f"nothing was stamped")
        else:
            print("Bitcoin: `ots` not installed; `pip install opentimestamps-client`")
        return 0

    if a.cmd == "reconcile":
        cfg = _cfg(L); trust = _trust(a)
        base = _base_reader(cfg, trust, [], need_signer=True)
        if not base:
            print("no rpc/contract configured; nothing to reconcile")
            return 0
        done = L.reconcile(base)
        print(f"reconciled: {done}" if done else "nothing pending")
        return 0

    if a.cmd == "upgrade":
        bw = BitcoinWitness(L)
        for blk in L.blocks():
            try:
                if not bw.settle_backup(blk):
                    print(f"block {blk.index}: {_BAD_BACKUP}, nothing upgraded")
                    continue
                if not os.path.lexists(L.proof_path(blk.index, "hash.ots")):
                    continue
                if not bw.holds_proof(blk):
                    print(f"block {blk.index}: {_NOT_A_PROOF}")
                    continue
                done = bw.upgrade(blk)
                print(f"block {blk.index}: " + {"complete": "already complete",
                                                "pending": "still pending"}.get(done, done))
            except (OtsError, OSError) as e:  # ots not running, or the folder not writable
                print(f"block {blk.index}: could not check or upgrade the proof file ({e})")
        return 0

    if a.cmd == "proof-status":
        # block.yml's commit message reads this: main's history is never rewritten,
        # so it says what is on disk, checked as a proof of the block.
        # It runs after the Base anchor, which cannot be taken back, so it never fails.
        try:
            blk = L.read(a.index)
            # It judges the .ots alone, which is what a commit carries: a .bak is
            # gitignored, and whatever it holds never reaches main. It settles nothing.
            ots = L.proof_path(blk.index, "hash.ots")
            bak = ots.with_name(ots.name + ".bak")
            if not os.path.lexists(ots):
                print("none; not stamped, nightly stamps it"
                      + (" (the .ots.bak here is never committed; nightly works from main)"
                         if os.path.lexists(bak) else ""))
            elif not BitcoinWitness.available():
                print("unknown; ots is not installed to read the file there")
            elif BitcoinWitness(L).holds_proof(blk):
                print("stamped; a proof of this block")
            else:
                print("none; the file there is not a proof of this block")
        except Exception as e:  # noqa: BLE001
            # ots's own words go into main's history: printable ASCII only
            said = re.sub(r"[^ -~]", "?", str(e))
            print(f"unknown; the file there could not be read ({said})")
        return 0

    if a.cmd == "stamp":
        # Bitcoin only. `witness` would anchor on Base again, and block 0 was
        # anchored when the contract was deployed but never stamped.
        if not BitcoinWitness.available():
            raise SystemExit("`ots` not installed; `pip install opentimestamps-client`")
        bw = BitcoinWitness(L)
        failed = 0
        for blk in L.blocks():
            try:
                if not bw.settle_backup(blk):  # never stamp beside a backup
                    print(f"block {blk.index}: {_BAD_BACKUP}, nothing stamped")
                    failed += 1
                    continue
                if os.path.lexists(L.proof_path(blk.index, "hash.ots")):
                    if not bw.holds_proof(blk):
                        print(f"block {blk.index}: {_NOT_A_PROOF}")
                        failed += 1
                    continue
            except (OtsError, OSError) as e:  # ots not running, or the folder not writable
                print(f"block {blk.index}: could not check the proof file ({e})")
                failed += 1
                continue
            try:
                p = bw.stamp(blk)
                print(f"block {blk.index}: stamped -> {p.name} (pending until upgraded)")
            except (subprocess.CalledProcessError, OSError) as e:
                print(f"block {blk.index}: stamping failed ({e})")
                failed += 1
        return 1 if failed else 0

    if a.cmd == "verify":
        try:
            trust = _trust(a)
        except (TrustError, SchemaError) as e:
            print(f"trust anchor unusable: {e}")
            print(State.text(State.INVALID))
            return 1
        cfg = _cfg(L)
        base = btc = None
        if not a.offline:
            base = _base_reader(cfg, trust, a.rpc, need_signer=False)
            btc = BitcoinWitness(L, public=not a.no_public_bitcoin)  # reads the .ots, runs no ots
        state, report = verify_all(L, trust, base=base, bitcoin=btc)
        print("\n".join(report))
        need = REQUIRE[a.require]
        if state < need:
            print(f"required at least {State.text(need)}")
            return 1
        return 0

    if a.cmd == "deploy":
        cfg_path = L.root / "config.json"
        if cfg_path.exists() and _cfg(L).get("contract"):
            raise SystemExit(f"{cfg_path} already names a contract; the ledger is deployed once")
        g = L.read(0)
        w3 = _w3(a.rpc, a.chain_id)
        c = compile_contract()
        bw = BaseWitness(w3, None, c["abi"], private_key=_base_key())
        print(f"deployer {bw.account} "
              f"(balance {w3.from_wei(w3.eth.get_balance(bw.account), 'ether')} ETH)")
        found = find_deployment(w3, bw.account, c["abi"], g.hash)
        if found:
            addr, rcpt = found
            print(f"adopting the AikiriLedger already deployed at {addr}; nothing sent")
            bw.contract = w3.eth.contract(address=addr, abi=c["abi"])
        elif a.adopt_only:
            raise SystemExit("--adopt-only: no matching deployment found; nothing sent")
        else:
            addr = bw.deploy(g.hash, c["bytecode"], max_fee_eth=a.max_fee_eth)
            rcpt = bw.last_receipt
            print(f"deployed at {addr} tx {rcpt['transactionHash'].hex()}")
        if rcpt is None:
            raise SystemExit(f"contract at {addr} found but its creation receipt was not")
        if not wait_for_code(w3, addr):
            raise SystemExit(f"no code visible at {addr}; re-run later, nothing is lost")
        cost = receipt_cost(rcpt)
        assert bw.matches(g) and bw.genesis_hash() == g.hash, "contract lacks the genesis hash"
        cfg_path.write_text(json.dumps({"rpc": a.rpc, "chainId": a.chain_id, "contract": addr,
                                        "account": bw.account}, indent=2) + "\n")
        (L.root / "deploy.json").write_text(json.dumps(
            {"contract": addr, "chainId": a.chain_id, "genesisHash": g.hash,
             "deployer": bw.account, "tx": rcpt["transactionHash"].hex(),
             "baseBlock": int(rcpt["blockNumber"]), "solc": "0.8.26",
             "optimizer": {"enabled": True, "runs": 200}, **cost}, indent=2) + "\n")
        print(f"wrote {cfg_path} and {L.root / 'deploy.json'}")
        return 0


def _approve(path: Path, device: str, keyfile, out: Path | None = None) -> Request:
    """Show the request, ask the device key's passphrase, write the sealed request."""
    import getpass
    kf = Path(keyfile) if keyfile else softkey.default_path(device)
    if not kf.exists():
        raise SystemExit(f"no approval key at {kf}; run `aikiri-ledger approve-keygen`")
    payload = loads_strict(path.read_text())
    try:
        roots = parse_roots(payload["roots"], "roots")
        index, prev_hash = payload["index"], payload["prev_hash"]
        nonce, validator = payload["nonce"], payload["validator"]
    except (KeyError, SchemaError) as e:
        raise SystemExit(f"{path} is not a request payload: {e}")

    # Show her what she is approving, before the passphrase.
    print(f"Approve block {index} of the Aikiri Network")
    print(f"  previous   {prev_hash}")
    print(f"  {roots[0]['kind']:<10} {roots[0]['sha256']}")
    print(f"  nonce      {nonce}")
    print(f"  validator  {validator}")
    print()
    approver = softkey.load(kf, getpass.getpass("passphrase: "))
    req = Request.build(index=index, prev_hash=prev_hash, roots=roots, nonce=nonce,
                        validator=validator, approver=approver)
    out = out or path
    out.write_text(req.to_json())
    print(f"approved by {approver.device}; sealed request written to {out}")
    return req


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)


def _git_add(cwd: Path, paths) -> subprocess.CompletedProcess:
    """git add, the paths on stdin: a cohort can be more files than a command line holds."""
    return subprocess.run(["git", "-C", str(cwd), "add", "--pathspec-from-file=-", "--pathspec-file-nul"],
                          capture_output=True, text=True, input="\0".join(sorted(paths)))


def _checkout(ledger: Ledger, request: Path | None = None,
              with_files: tuple[Path, ...] = ()) -> tuple[Path, str, set[str]]:
    """The git checkout holding the ledger, the request's path inside it, and every path the
    push may carry (the request, and the certificate files written beside it). Refuses when
    anything else is staged, before anything is approved, written or added."""
    top = _git(ledger.root, "rev-parse", "--show-toplevel")
    if top.returncode:
        raise SystemExit(f"not pushed: {ledger.root} is not in a git checkout")
    root = Path(top.stdout.strip())
    base = root.resolve()
    rel = str((request or ledger.requests_dir / "next.json").resolve().relative_to(base))
    allowed = {rel} | {str(f.resolve().relative_to(base)) for f in with_files}
    staged = _git(root, "diff", "--cached", "--name-only", "-z").stdout.split("\0")
    if [f for f in staged if f and f not in allowed]:
        raise SystemExit("not pushed: other files are staged; commit or unstage them first")
    return root, rel, allowed


def _sync(ledger: Ledger) -> None:
    """`seal --push` starts from what block.yml last wrote: the previous request is gone
    and its block is in, so the next document is not refused as waiting."""
    root, _, _ = _checkout(ledger)
    p = _git(root, "pull", "--ff-only", "-q")
    if p.returncode:
        raise SystemExit(f"not pulled: git pull --ff-only failed: {p.stderr.strip()[:300]}")


def _unpublished_only(root: Path, allowed: set[str]) -> None:
    """A plain `git push` sends every local commit, so refuse unless each one not yet on
    the upstream changes only what this push carries (a request committed by an earlier,
    failed push)."""
    ahead = _git(root, "rev-list", "@{u}..HEAD")
    if ahead.returncode:
        raise SystemExit(f"not pushed: the branch has no upstream: {ahead.stderr.strip()[:300]}")
    for c in ahead.stdout.split():
        files = _git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", c).stdout.split("\0")
        files = [f for f in files if f]
        if not files or not set(files) <= allowed:
            raise SystemExit(f"not pushed: local commit {c[:7]} is not on the remote yet; "
                             f"push or drop it first")


def _push_request(path: Path, device: str, keyfile, ledger: Ledger,
                  with_files: tuple[Path, ...] = ()) -> int:
    """`seal --push`: approve the waiting request if it is not yet, then commit and push
    only that file (and, for a certificate cohort or revocation, the public files written
    beside it). The passphrase stays hers; block.yml does the rest."""
    root, rel, allowed = _checkout(ledger, path, with_files)
    _unpublished_only(root, allowed)
    if "approval" not in loads_strict(path.read_text()):
        _approve(path, device, keyfile)
    if _git_add(root, allowed).returncode:
        raise SystemExit(f"not pushed: git add {rel} failed")
    staged = [f for f in _git(root, "diff", "--cached", "--name-only", "-z").stdout.split("\0") if f]
    if not set(staged) <= allowed:
        raise SystemExit("not pushed: other files are staged; commit or unstage them first")
    if staged:
        index = loads_strict(path.read_text())["index"]
        c = _git(root, "commit", "-q", "-m", f"Request block {index}")
        if c.returncode:
            raise SystemExit(f"not pushed: git commit failed: {c.stderr.strip()[:300]}")
    # Named, never a bare push: push.default=matching would send every branch.
    head = _git(root, "symbolic-ref", "-q", "HEAD").stdout.strip()
    up = _git(root, "for-each-ref", "--format=%(upstream:remotename)%09%(upstream:remoteref)", head)
    remote, _, ref = up.stdout.strip().partition("\t")
    if not (remote and ref):
        raise SystemExit("not pushed: the branch has no upstream")
    p = _git(root, "push", remote, f"HEAD:{ref}")
    if p.returncode:
        raise SystemExit(f"not pushed: git push failed: {p.stderr.strip()[:300]}")
    print("pushed. The block run waits for your approval in GitHub; once the block is written "
          "it tells the app itself")
    return 0


def _report_block(a, L: Ledger) -> int:
    """block.yml's last word: for each client document the block seals, tell the app by
    its fingerprint. The record id was never here to send."""
    blk = next((b for b in L.blocks() if b.index == a.index), None)
    if blk is None:
        raise SystemExit(f"no block {a.index}")
    docs = [(sealing.KIND_DOCUMENT[r["kind"]], r["sha256"]) for r in blk.roots
            if r.get("kind") in sealing.KIND_DOCUMENT]
    if not docs:
        print(f"block {blk.index} seals no client document; nothing to report")
        return 0
    app, secret = os.environ.get(sealing.URL_ENV), os.environ.get(sealing.SECRET_ENV)
    if not app or not secret:
        print(f"not reported: {sealing.URL_ENV} and {sealing.SECRET_ENV} are not both set")
        return 0
    try:
        facts = sealing.sealed_facts(L, blk)
        url = sealing.report_url(app)
    except SchemaError as e:
        raise SystemExit(f"not reported: {e}")
    if not facts.base_tx:
        raise SystemExit("not reported: the block has no Base receipt yet")
    worst = 0
    for document, sha in docs:
        status, text = sealing.post(url, secret, sealing.report_payload(None, document, sha, facts))
        said = re.sub(r"[^ -~]", "?", text)[:300]
        print(f"{document} {sha}: reported to {url}: {status} {said}")
        worst = worst or (0 if 200 <= status < 300 else 1)
    return worst


def _seal(a, L: Ledger) -> int:
    """Request the document's block, or report the block that holds it. Never both,
    and a repeat changes nothing: one fingerprint, one block, one request."""
    document = getattr(a, "document", None) or "agreement"
    try:
        kind = sealing.kind_for(document)
        rid = sealing.record_id(a.record_id)
        sha = sealing.fingerprint(a.sha256)
    except SchemaError as e:
        raise SystemExit(f"refused: {e}")

    if a.push:
        _sync(L)
    blk, had = sealing.find(L, sha)
    if blk is not None:
        if had != kind:
            raise SystemExit(f"refused: this file is already sealed as {had} in block {blk.index}; "
                             f"one file is one document")
        try:
            facts = sealing.sealed_facts(L, blk)
        except SchemaError as e:
            raise SystemExit(f"refused: {e}")
        print(f"{document} {sha} is sealed: block {facts.index} ({facts.timestamp})")
        print(f"  Base  {facts.base_tx or 'not anchored yet'}")
        print(f"  check {sealing.verify_url(sha)}")
        app = a.report or os.environ.get(sealing.URL_ENV)
        if not app:
            print(f"not reported: pass --report https://<app> or set {sealing.URL_ENV}")
            return 0
        if not facts.base_tx:
            raise SystemExit("not reported: the block has no Base receipt yet; pull and run this again")
        secret = os.environ.get(sealing.SECRET_ENV)
        if not secret:
            raise SystemExit(f"not reported: set {sealing.SECRET_ENV} to the app's seal bearer")
        try:
            url = sealing.report_url(app)
        except SchemaError as e:
            raise SystemExit(f"not reported: {e}")
        body = sealing.report_payload(rid, document, sha, facts)
        status, text = sealing.post(url, secret, body)
        said = re.sub(r"[^ -~]", "?", text)[:300]
        print(f"reported to {url}: {status} {said}")
        return 0 if 200 <= status < 300 else 1

    try:
        waiting = sealing.pending(_requests(L))
    except SchemaError as e:
        raise SystemExit(f"refused: {e}")
    for p, root in waiting:
        if root["sha256"] == sha:
            if root["kind"] != kind:
                raise SystemExit(f"refused: {p} already asks to seal this file as {root['kind']}")
            if a.push:
                return _push_request(p, a.device, a.keyfile, L)
            print(f"{document} {sha} is already requested in {p}; nothing changed")
            print("approve it if you have not, commit and push it; once the block is written, "
                  "pull and run this line again to report it")
            return 0
    if waiting:
        raise SystemExit(f"refused: {', '.join(str(p) for p, _ in waiting)} is waiting; one block, "
                         f"one request. Push that one first, then run this again")

    trust = _trust(a)
    head = L.head()
    payload = Request.unsigned(index=head.index + 1, prev_hash=head.hash,
                               roots=[{"kind": kind, "sha256": sha}],
                               validator=trust.validator or head.validator, nonce=new_nonce())
    # Always here: block.yml runs on ledger/requests/*.json and nowhere else, and only
    # a request here is seen by the next run of this line.
    out = L.requests_dir / "next.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL, not exists(): exists() is False for a dangling symlink, and a plain write
    # would follow it and create its target. O_EXCL refuses any link, whatever it points at.
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except FileExistsError:
        raise SystemExit(f"refused: {out} exists; nothing overwritten")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"unsigned request for block {payload['index']} written to {out}: {kind} {sha}")
    if a.push:
        return _push_request(out, a.device, a.keyfile, L)
    print(f"next: aikiri-ledger approve {out}, then commit and push it. Once the block is "
          f"written, pull and run this line again to report it")
    return 0

def _where(L: Ledger, kind: str, sha: str) -> tuple[str, int, Path | None]:
    """Where one root stands: ("sealed", block, None), ("waiting", index, request) or
    ("free", next index, None). Refuses what `seal` refuses: the same hash under another
    kind, or another request waiting (one block, one request)."""
    blk, had = sealing.find(L, sha)
    if blk is not None:
        if had != kind:
            raise SystemExit(f"refused: {sha} is already sealed as {had} in block {blk.index}")
        return "sealed", blk.index, None
    try:
        waiting = sealing.pending(_requests(L))
    except SchemaError as e:
        raise SystemExit(f"refused: {e}")
    head = L.head()
    for p, root in waiting:
        if root["sha256"] == sha:
            if root["kind"] != kind:
                raise SystemExit(f"refused: {p} already asks to seal {sha} as {root['kind']}")
            r = loads_strict(p.read_text())
            if r.get("index") != head.index + 1 or r.get("prev_hash") != head.hash:
                # Another block landed first: this request can never be written. Proofs
                # naming its index would name someone else's block.
                raise SystemExit(f"refused: {p} is stale (it asks for block {r.get('index')} after "
                                 f"a block that is no longer the head); delete it and run this again")
            return "waiting", head.index + 1, p
    if waiting:
        raise SystemExit(f"refused: {', '.join(str(p) for p, _ in waiting)} is waiting; one block, "
                         f"one request. Push that one first, then run this again")
    return "free", head.index + 1, None


def _write_request(a, L: Ledger, kind: str, sha: str) -> Path:
    trust = _trust(a)
    head = L.head()
    payload = Request.unsigned(index=head.index + 1, prev_hash=head.hash,
                               roots=[{"kind": kind, "sha256": sha}],
                               validator=trust.validator or head.validator, nonce=new_nonce())
    out = L.requests_dir / "next.json"   # block.yml reads ledger/requests/*.json and nothing else
    if out.exists():
        raise SystemExit(f"refused: {out} exists; nothing overwritten")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"unsigned request for block {payload['index']} written to {out}: {kind} {sha}")
    return out


def _cohort_out(out: Path, root: str, fps: list[str]) -> None:
    """`build`'s folder holds this cohort's root.txt and proofs, or nothing yet. Anything
    else there is refused before a byte is written, so no other cohort's proof is replaced."""
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise SystemExit(f"refused: {out} is not a folder")
    if not out.exists():
        return
    mine = {f"{fp}.json" for fp in fps} | {"root.txt"}
    for p in out.iterdir():
        if p.name not in mine or p.is_symlink() or not p.is_file():
            raise SystemExit(f"refused: {out} holds {p.name}, which is not this cohort's; "
                             f"use an empty folder")
        if p.name == "root.txt":
            if p.read_text().strip() != root:
                raise SystemExit(f"refused: {p} is another cohort's root")
        else:
            _same_cohort(p, root)


def _same_cohort(p: Path, root: str) -> None:
    try:
        theirs = cohort.parse_proof(p.read_bytes())["root"]
    except (SchemaError, OSError):
        raise SystemExit(f"refused: {p} is not a proof; nothing overwritten")
    if theirs != root:
        raise SystemExit(f"refused: {p} is a proof of another cohort ({theirs}); "
                         f"a certificate is in one cohort only")


def _write_atomic(path: Path, text: str) -> None:
    """Whole or not at all: an interrupted write never leaves half a proof behind."""
    # A fresh, unguessable name, created exclusively (O_EXCL never follows a link), so
    # nothing planted beside the proof can redirect the write. os.replace swaps the name
    # itself: a link at `path` is replaced, never written through.
    import tempfile
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _certs(L: Ledger) -> Path:
    return L.root / cohort.CERTS_DIR


def _public_ok(d: Path) -> None:
    """ledger/certs and ledger/certs/revoked are plain folders, never links out of the ledger."""
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        raise SystemExit(f"refused: {d} is not a folder")


def _write_proofs(out: Path, fps: list[str], block: int | None, *, root_txt: bool) -> list[Path]:
    root, proofs = cohort.build(fps, block=block)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if root_txt:
        _write_atomic(out / "root.txt", root + "\n")
    for pr in proofs:
        f = out / f"{pr['leaf']}.json"
        if f.is_symlink():
            raise SystemExit(f"refused: {f} is a link; nothing overwritten")
        _write_atomic(f, cohort.proof_json(pr))
        written.append(f)
    where = f"naming block {block}" if block is not None else "naming no block yet"
    print(f"{len(proofs)} proof(s) written to {out}/, {where}")
    return written


def _cohort(a, L: Ledger) -> int:
    """Certificates: one cohort, one root, one block; one proof per certificate."""
    if a.cohort_cmd in ("build", "seal"):
        if a.cohort_cmd == "seal" and a.push:
            _sync(L)    # first: the fingerprint file is read as the pull leaves it
        try:
            fps = cohort.leaves(cohort.read_fingerprints(Path(a.fingerprints).read_text()))
        except (SchemaError, OSError, UnicodeDecodeError) as e:
            raise SystemExit(f"refused: {a.fingerprints}: {e}")
        root = cohort.root(fps)
        print(f"cohort of {len(fps)} certificate(s), root {root}")
        if a.cohort_cmd == "build":
            out = Path(a.out)
            here = L.root.resolve()
            if out.resolve() == here or here in out.resolve().parents:
                raise SystemExit(f"refused: {out} is inside the ledger; `cohort seal` writes the "
                                 f"public proofs there itself. Build into a folder of your own")
            _cohort_out(out, root, fps)
            _write_proofs(out, fps, None, root_txt=True)
            print("nothing requested; `aikiri-ledger cohort seal` asks for the block")
            return 0
        certs = _certs(L)
        _public_ok(certs)
        for fp in fps:   # a certificate already published in another cohort is refused
            f = certs / f"{fp}.json"
            if f.is_symlink():
                raise SystemExit(f"refused: {f} is a link; nothing written")
            if f.exists():
                _same_cohort(f, root)
        state, index, req = _where(L, cohort.KIND, root)
        if state == "sealed":
            files = _write_proofs(certs, fps, index, root_txt=False)
            print(f"already sealed in block {index}; nothing requested")
            if a.push:   # a proof missing or damaged on main is put back there
                return _push_files(L, files, f"Proofs of the cohort sealed in block {index}")
            return 0
        if state == "free":
            req = _write_request(a, L, cohort.KIND, root)
        else:
            print(f"already requested in {req}; nothing changed")
        files = _write_proofs(certs, fps, index, root_txt=False)
        if a.push:
            return _push_request(req, a.device, a.keyfile, L, tuple(files))
        print(f"next: aikiri-ledger approve {req}, then commit and push it with {certs}/. "
              f"The proofs are good once block {index} is written")
        return 0

    if a.cohort_cmd == "verify":
        return _cohort_verify(a, L)

    # revoke: only a certificate verify would call VALID here, after the pull
    if a.push:
        _sync(L)        # first: the proof is read from the checkout as it is after the pull
    proof = _read_proof(a.proof, _certs(L))
    verdict, why = _verdict(a, L, proof)
    if verdict == "REVOKED":
        mark, named, real = _mark_state(L, proof["leaf"])
        if named == real:
            print(f"certificate {proof['leaf']} is already {why[-2]}; nothing changed")
            if a.push:   # a pointer committed by an earlier push that failed is sent now
                return _push_files(L, [mark], f"Point the revoked certificate at block {real}")
            return 0
        # Revoked on the ledger, but the page's pointer is missing or wrong: put it right,
        # or the check page would go on calling the certificate valid.
        _public_ok(_certs(L)); _public_ok(mark.parent)
        if mark.is_symlink():
            raise SystemExit(f"refused: {mark} is a link; nothing overwritten")
        mark.parent.mkdir(parents=True, exist_ok=True)
        _write_atomic(mark, cohort.revoked_json(proof["leaf"], real))
        print(f"certificate {proof['leaf']} is already {why[-2]}; {mark} now names block {real}")
        if a.push:
            return _push_pointer(L, mark, real)
        print(f"next: commit and push {mark}")
        return 0
    if verdict != "VALID":
        raise SystemExit(f"refused: {verdict}: {'; '.join(why)}")
    state, index, req = _where(L, "revocation", proof["leaf"])
    if state == "sealed":   # landed since the check above, after the pull
        print(f"certificate {proof['leaf']} is already revoked in block {index}; nothing changed")
        return 0
    revoked_dir = _certs(L) / cohort.REVOKED_DIR
    _public_ok(_certs(L)); _public_ok(revoked_dir)
    mark = revoked_dir / f"{proof['leaf']}.json"
    if mark.is_symlink():
        raise SystemExit(f"refused: {mark} is a link; nothing overwritten")
    if state == "free":
        req = _write_request(a, L, "revocation", proof["leaf"])
    else:
        print(f"already requested in {req}; nothing changed")
    revoked_dir.mkdir(parents=True, exist_ok=True)
    _write_atomic(mark, cohort.revoked_json(proof["leaf"], index))
    print(f"{mark} written, naming block {index}")
    if a.push:
        return _push_request(req, a.device, a.keyfile, L, (mark,))
    print(f"next: aikiri-ledger approve {req}, then commit and push it with {mark}")
    return 0


_FP_NAME = re.compile(r"\A[0-9a-f]{64}\Z")


def _named_right(path: Path, proof: dict, certs: Path | None = None) -> None:
    """A proof filed under a fingerprint's name must be that certificate's proof, in any
    letter case; and a file in ledger/certs/ must be named exactly <its leaf>.json."""
    stem = path.stem.lower()
    if _FP_NAME.match(stem) and path.suffix.lower() == ".json" and proof["leaf"] != stem:
        raise SchemaError(f"{path.name} holds the proof of another certificate ({proof['leaf']})")
    try:
        in_certs = certs is not None and path.resolve().parent == certs.resolve()
    except OSError:
        in_certs = False
    if in_certs and path.name != f"{proof['leaf']}.json":
        raise SchemaError(f"{path.name} in {certs.name}/ is not named for the certificate it proves")


def _push_pointer(L: Ledger, mark: Path, block: int) -> int:
    return _push_files(L, [mark], f"Point the revoked certificate at block {block}")


def _push_files(L: Ledger, files, message: str) -> int:
    """Commit and push these public files alone, for a block already on the ledger: no
    request, no passphrase (they assert nothing the ledger does not already say, and every
    reader checks the block they name). Nothing new to commit is still a push, and fine."""
    files = list(files)
    root, _, allowed = _checkout(L, files[0], tuple(files[1:]))
    _unpublished_only(root, allowed)
    if _git_add(root, allowed).returncode:
        raise SystemExit("not pushed: git add failed")
    staged = [f for f in _git(root, "diff", "--cached", "--name-only", "-z").stdout.split("\0") if f]
    if not set(staged) <= allowed:
        raise SystemExit("not pushed: other files are staged; commit or unstage them first")
    if staged:
        c = _git(root, "commit", "-q", "-m", message)
        if c.returncode:
            raise SystemExit(f"not pushed: git commit failed: {c.stderr.strip()[:300]}")
    head = _git(root, "symbolic-ref", "-q", "HEAD").stdout.strip()
    up = _git(root, "for-each-ref", "--format=%(upstream:remotename)%09%(upstream:remoteref)", head)
    remote, _, ref = up.stdout.strip().partition("\t")
    if not (remote and ref):
        raise SystemExit("not pushed: the branch has no upstream")
    p = _git(root, "push", remote, f"HEAD:{ref}")
    if p.returncode:
        raise SystemExit(f"not pushed: git push failed: {p.stderr.strip()[:300]}")
    print("pushed")
    return 0


def _read_proof(path: str, certs: Path | None = None) -> dict:
    try:
        proof = cohort.parse_proof(Path(path).read_bytes())
        _named_right(Path(path), proof, certs)
        return proof
    except SchemaError as e:
        raise SystemExit(f"INVALID  {path}: {e}")
    except OSError:
        raise SystemExit(f"INVALID  {path}: could not read the file")


def _mark_state(L: Ledger, fingerprint: str) -> tuple[Path, int | None, int | None]:
    """The revoked/ pointer, the block it names (None if absent or unreadable), and the
    block that really revokes the fingerprint (None if none)."""
    mark = _certs(L) / cohort.REVOKED_DIR / f"{fingerprint}.json"
    named = None
    if mark.is_file() and not mark.is_symlink():
        try:
            r = cohort.parse_revoked(mark.read_bytes())
            named = r["block"] if r["fingerprint"] == fingerprint else None
        except (SchemaError, OSError):
            named = None
    blk = cohort.revocation_block(fingerprint, L.blocks())
    return mark, named, (blk.index if blk is not None else None)


def _verdict(a, L: Ledger, proof: dict) -> tuple[str, list[str]]:
    """The proof against this ledger copy, and the copy itself checked offline: a copy that
    does not verify makes every certificate on it INVALID."""
    chain, notes = verify_chain(L, _trust(a))
    try:
        verdict, why = cohort.status(proof, L)
    except SchemaError as e:
        verdict, why = "INVALID", [f"unreadable block: {e}"]
    if verdict != "INVALID" and chain == State.INVALID:
        verdict, why = "INVALID", why + ["this ledger copy does not verify: " + next(
            (n for n in notes if ": ok (" not in n), notes[-1])]
    if chain == State.INVALID and not (getattr(a, "trust", None) or os.environ.get("AIKIRI_TRUST")):
        why = why + ["no trust file given: pass --trust <file> (the published trust anchor); "
                     "without it no approval key is known and no block can read as approved"]
    return verdict, why + [f"ledger: {State.text(chain)} (this copy, offline; "
                           f"`aikiri-ledger verify` checks Base and Bitcoin)"]


def _as_file(given: str) -> Path | None:
    """The file `given` names, or None when it is a link or payload. A link (it has a '#')
    goes straight to the payload reader; anything else is a file only if it opens as one.
    A payload too long to be a file name makes the filesystem refuse it: that, too, means
    payload, never an error carrying the payload's text."""
    if "#" in given:
        return None
    try:
        p = Path(given)
        return p if p.is_file() else None
    except (OSError, ValueError):
        return None


def _cohort_verify(a, L: Ledger) -> int:
    """One certificate, given as its proof file, its issuer record (a JSON file) or the
    payload of its link. A record or payload is looked up by fingerprint in ledger/certs."""
    given = a.proof
    # Never print `given`, and never let it near the filesystem unless it can be a path: a
    # payload is the whole record, holder's name included, and a long one is no file name.
    try:
        p = _as_file(given)
        if p is not None:
            obj = cohort._loads(p.read_bytes())
            if not isinstance(obj, dict):
                raise SchemaError("the file holds neither a proof nor a record")
            if "path" in obj:
                proof = cohort.parse_proof(obj)
                _named_right(p, proof, _certs(L))
                fp = None
            else:
                fp = cohort.record_fingerprint(obj)
        else:
            fp = cohort.record_fingerprint(cohort.decode_payload(given))
    except SchemaError as e:
        print(f"INVALID  {e}")
        return 1
    except (OSError, ValueError):
        print("INVALID  could not read that file")
        return 1
    if fp is not None:
        f = _certs(L) / f"{fp}.json"
        if f.is_symlink() or not f.is_file():
            print(f"NOT FOUND  certificate {fp}")
            print(f"  no proof at {f} (not sealed yet, or this copy is behind: git pull)")
            return 1
        try:
            proof = cohort.parse_proof(f.read_bytes())
        except (SchemaError, OSError) as e:
            print(f"INVALID  certificate {fp}\n  {f}: {e}")
            return 1
        if proof["leaf"] != fp:
            print(f"INVALID  certificate {fp}\n  {f} is the proof of another certificate")
            return 1

    verdict, why = _verdict(a, L, proof)
    mark, named, real = _mark_state(L, proof["leaf"])
    if verdict == "VALID" and mark.is_file() and not mark.is_symlink():
        why.insert(-1, f"a revocation is requested ({mark.name}) but no block on this ledger seals it yet")
    if verdict == "REVOKED" and named != real:
        why.insert(-1, f"warning: {mark} {'is missing' if named is None else f'names block {named}'}, "
                       f"so the check page does not show this revocation; "
                       f"`aikiri-ledger cohort revoke` on this proof puts it right")
    print(f"{verdict}  certificate {proof['leaf']}")
    for line in why:
        print(f"  {line}")
    return 0 if verdict == "VALID" else 1


if __name__ == "__main__":
    sys.exit(main())
