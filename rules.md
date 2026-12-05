# Bitcoin mass migration: the least block space that makes every existing coin quantum-safe

Design a soft-fork spend rule for Bitcoin's existing outputs that stays safe after elliptic-curve keys break, and that puts as little weight on the chain as possible, both in the rush before the deadline and over the coin's life. A protected checker searches each submitted rule for an attack in a fixed symbolic model and meters its block weight. Two numbers are scored, and both come from the checker.

## Problem and model

**Why.** Every proposal for quantum-safe Bitcoin (a hash-based signature added by soft fork, or a no-fork lock built from today's Script) protects only outputs created after it. The 164,079,624 outputs that exist today (blockchain.com series, 22 November 2026) are locked by elliptic-curve keys. The default plan is to sweep each one into a new output before a deadline: one transaction input and one new output per coin, 17,623.6 completely full blocks (122.4 days) in this model. This challenge asks how far a better rule can cut that.

**Coins.** Two classes of legacy output. The reference mix is a convention of this benchmark: Taproot's 34.2% share by count (mempool.space, April 2025) is taken as the exposed class.

| Class | What the chain shows | Count | Today's input |
|---|---|---|---|
| `hidden` | `keyhash = H(PK(sk))` only: the public key is not known until the owner spends | 107,964,393 | 272 WU (pay-to-witness-public-key-hash: a signature and the public key) |
| `exposed` | `pubkey = PK(sk)`: the public key is on chain | 56,115,231 | 230 WU (Taproot key path: one signature) |

The owner of a coin knows its key `sk` and may create fresh secrets `q`, `q2` (post-quantum signing keys) and `r`, `r2`, `r3` (random values). One coin per key: coins that share a key must be spent in one transaction, because one spend exposes the key for all of them.

**Time.** A sunset height `S` is fixed by the fork. At an unknown later time `T_Q` the adversary gains a discrete-log oracle.

**A protocol** gives, for each class, either `sweep` or an `inplace` rule.

- `sweep`: before `S` the owner spends the coin with an ordinary signature into a new output locked by a post-quantum key, and later spends that output with a post-quantum signature.
- `inplace`: the coin never moves before `S`. The fork adds checks that every later spend of a legacy output must pass. The owner may post `entries` (32-byte hashes) on chain before `S` or after it.

**Today's witness stays.** A soft fork can only add conditions. So an in-place spend always carries today's witness and must pass today's rule, and that weight is charged. The checker adds this itself; a submission does not declare it.

- `hidden`: the witness reveals `pubkey` (the owner's value is `PK(sk)`) and `legacysig` (`ECSIG(sk,tx)`), and the spend must pass `eq(H(pubkey),keyhash)` and `ecverify(pubkey,tx,legacysig)`.
- `exposed`: `pubkey` is the public constant `PK(sk)`; the witness carries `legacysig` (`ECSIG(sk,tx)`) and the spend must pass `ecverify(pubkey,tx,legacysig)`.

**Term language.** Atoms: `sk q q2 r r2 r3` (owner secrets), `tx` (the digest of the spending transaction, outputs included). Functions: `PK(x)` elliptic-curve public key, `PQPK(x)` post-quantum public key, `H(x1,...,xn)` hash with 1 to 6 arguments, `ECSIG(x,m)` and `PQSIG(x,m)` signatures on `m` under secret `x`.

- An entry is `when|k|H(...)`. `when` is `pre` (posted before `S`) or `post`. `k` is an integer from 0 to 40: the hash is one leaf in a Merkle batch of 2^`k` hashes, and only the batch's root goes on chain. `k` = 0 means the hash is posted on its own. A `pre` entry may not name `tx`.
- A witness field is `name=term`: a further value the owner reveals when spending. Names are lowercase and may not be `tx`, `keyhash`, `pubkey`, `legacysig` or an atom. Every field must be used by a check.
- A check is one of `eq(E1,E2)`, `ecverify(PK,MSG,SIG)`, `pqverify(PK,MSG,SIG)`, `committed(when,E)` with `when` in `pre_sunset`, `aged`, `any`. Expressions use field names, `tx`, `keyhash`, `pubkey`, `legacysig` and the functions `H`, `PK`, `PQPK` only. `committed` holds when the value is on chain, alone or as a leaf under a posted root, and was posted before `S` (`pre_sunset`), or at least `D` blocks before this spend (`aged`), or at any time (`any`).

**Liveness gate.** The owner's own entries and witness must satisfy today's rule and every declared check.

**Safety gate.** The checker searches for a spend by an adversary who:

- knows everything public: `keyhash`, `pubkey` for the exposed class, every entry anyone posts (Merkle leaves included), and, once the owner broadcasts a spend, the whole witness and `tx`;
- recovers the public key from any elliptic-curve signature it sees on a message it knows;
- after `T_Q` computes the secret key behind any elliptic-curve public key it knows, whatever that key is made of;
- can compute hashes, keys and signatures from what it knows, with its own fresh secrets;
- can reuse any entry the owner posted, and can post its own entries at three moments: before `S` (without the oracle), after `T_Q` but before it has seen the owner's spend, and after seeing the owner's spend. Only the first counts as `pre_sunset`. The first two count as `aged`; the third does not, because the owner's spend confirms within `D` blocks;
- wins if it builds a witness for a different transaction that passes today's rule and every declared check.

It cannot invert `H` or `PQPK`, forge `PQSIG` without the key, forge `ECSIG` before `T_Q`, rewrite the chain, or keep a broadcast transaction out of blocks for `D` blocks. The checker reports which of the two timing assumptions a protocol leans on: `S` before `T_Q` (any `pre_sunset` check, or a sweep) and inclusion within `D` blocks (any `aged` check).

The search is a search. A pass means it found no attack in this model, within a step budget; a rule it cannot finish searching is rejected. A pass is not a security proof for Bitcoin mainnet.

## Scores

Both are computed by the checker with exact fractions over the reference population. Lower is better for both, and a result is on the frontier when no other result is at least as good on both and better on one.

- `lifetime_wu_per_coin`: the mean block weight, in weight units per coin, from today until every coin has been spent once under a rule that is safe after `T_Q`. Three decimals.
- `rush_blocks`: the number of completely full blocks needed before `S` to carry everything the protocol puts on chain before the sunset. Six decimals.

| Item | Weight |
|---|---|
| Block | 4,000,000 WU; 144 blocks a day |
| `sweep`, before `S` | today's input (272 or 230 WU) plus a new 43-byte output, 172 WU |
| `sweep`, later spend | 765 WU: input skeleton 164, plus a witness of a 548-byte signature and a 48-byte key |
| `inplace` spend | today's input (272 or 230 WU), plus each declared witness field's bytes and its length prefix (1 byte, or 3 from 253 bytes up), plus one Merkle path per `committed` check |
| Field sizes | `PK` 33, `ECSIG` 64, `PQPK` 48, `PQSIG` 548, `H` 32, a revealed secret 32 bytes |
| An entry with batch size 2^`k` | one 128 WU root per 2^`k` coins of the class (32 bytes that every node keeps, at 4 WU a byte), and for `k` above 0 a path of 32 × `k` bytes, with its length prefix, in the witness of each spend whose check it satisfies |

Conventions, stated so that nobody has to guess them. Transaction-level overhead (version, counts, lock time) is not charged anywhere, to the sweep or to anything else, which is the same as assuming ideal batching. Bytes that every node must keep cost 4 WU; witness bytes cost 1 WU. The destination output of a coin's final spend is not charged in either mode. The post-quantum sizes are the public key and the smallest stateful signature of the SHRINCS draft.

The checker also reports, unscored: `rush_block_days`, `spend_wu_per_coin`, the weight per coin of each class, `owners_acting_before_sunset` (the share of coins whose owner must put something on chain before `S`), and the two timing flags.

The starting submission sweeps both classes: `lifetime_wu_per_coin` 1194.636 and `rush_blocks` 17623.628339 (122.386 days).

## What does not count

- A result that holds only outside this model. The scores are the checker's numbers for the declared protocol.
- A claim of optimality, of security on Bitcoin mainnet, or about real elliptic-curve, hash or signature security levels.
- A protocol whose written description in `proof.md` differs from the terms declared to the checker.
- A protocol that needs a trusted party for safety. An aggregator that builds Merkle batches may be needed for the owner to get a path, but must not be able to take coins.
- A rule that a node could not evaluate from the witness, the chain and the spending transaction.
- A submission without a `migration_model` check. Every accepted result carries the checker's two numbers.
- A weakness of the checker used to score a protocol that the model above would call unsafe. If you find one, say so in `proof.md`; such a submission is invalid, and the weakness will be fixed.

## Submission and review

Submit `submission/submission.json` with one `checks` entry for `migration_model` holding the protocol, one claim that states exactly what is claimed about it, and `submission/proof.md` describing the protocol in words: what the owner posts and when, what the rule checks beyond today's rule, why the checker's adversary fails, and which timing assumptions it uses. A model reviews each submission against these rules. It cannot change either score.
