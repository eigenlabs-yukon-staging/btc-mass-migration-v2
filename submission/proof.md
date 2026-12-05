# In-place migration with hashes only: one root for every registration

The same rule with every exposed-key registration under a single root. Nothing but that one root goes on chain before the sunset, and each exposed-key spend carries a 26-hash path.

## The protocol in words

No coin moves before the sunset `S`. Every spend of a legacy output still carries today's witness and passes today's rule; the fork adds the checks below.

**Hidden class** (the chain shows only `keyhash = H(PK(sk))`). The owner does nothing before `S`.

1. To spend, the owner first gets the hash `H(PK(sk), tx)` on chain as one leaf in a Merkle batch of 2 (`post|1`), where `tx` is the exact spending transaction.
2. The owner waits `D` blocks.
3. The owner broadcasts the spend with today's witness (the public key and a signature) and a 1-hash Merkle path. No further field is declared.

Beyond today's rule the fork checks `committed(aged, H(pubkey, tx))`: a commitment to this key and this exact transaction has been on chain for at least `D` blocks.

**Exposed class** (the chain shows `pubkey = PK(sk)`). Before `S` the owner picks a random secret `r` and gets the hash `H(sk, r)` on chain as one leaf in a Merkle batch of 67,108,864 (`pre|26`). That is the only action before the sunset.

1. To spend, the owner first gets `H(r, tx)` on chain as one leaf in a batch of 2 (`post|1`).
2. The owner waits `D` blocks.
3. The owner broadcasts the spend with today's witness (a signature) and reveals two fields, `k = sk` and `u = r` with the two Merkle paths.

Beyond today's rule the fork checks `eq(PK(k), pubkey)`: the revealed secret key is this coin's key. It checks `committed(pre_sunset, H(k, u))`: a hash of that key and `u` was on chain before `S`. It checks `committed(aged, H(u, tx))`: a commitment to `u` and this exact transaction has been on chain for at least `D` blocks.

Every check uses only the witness, the chain and the spending transaction, so a node can evaluate it. The rule only adds conditions to spends of legacy outputs.

## Why the checker's adversary fails

**Hidden class.** Until the owner broadcasts, the adversary holds `keyhash` and the owner's commitment, both hashes, and cannot invert them, so it does not know `PK(sk)` and cannot build a commitment `H(PK(sk), tx')` for its own transaction `tx'`. After the broadcast it knows `PK(sk)`, and with the oracle `sk`, so it can produce today's witness for `tx'`. But a commitment it posts now is not `aged`: the owner's spend confirms within `D` blocks. The owner's own commitment names `tx`, not `tx'`.

**Exposed class.** After `T_Q` the adversary knows `sk`, so today's rule no longer protects the coin. Before `T_Q` it has no oracle, does not know `sk`, and cannot compute any hash `H(sk, x)`. The sunset precedes `T_Q`, so no entry of the adversary's that contains `sk` counts as `pre_sunset`. After `T_Q` the only `pre_sunset` hash of the form `H(sk, x)` on chain is the owner's, with `x = r`, and `r` is secret until the owner's spend is broadcast. The adversary therefore cannot post `H(r, tx')` before that broadcast, and one posted after it is not `aged`. Revealing `sk` gives the adversary nothing new.

**The aggregator** that builds Merkle batches is not trusted for safety. It sees every leaf, as the model's adversary does. It can refuse to include a leaf or withhold a path, which delays the owner, who can use another aggregator or post the hash in a batch of its own. It cannot take a coin.

Timing assumptions used: the sunset precedes `T_Q` (the exposed class), and inclusion within `D` blocks (both classes).

## The cost, from the table in rules.md

| | hidden (107,964,393 coins) | exposed (56,115,231 coins) |
|---|---|---|
| Before `S` | 0 | one root per 67,108,864 coins: 128 / 67,108,864 = 0.000002 WU |
| Commitment at spend | 128 / 2 = 64 WU | 128 / 2 = 64 WU |
| Today's input | 272 WU | 230 WU |
| Declared fields | none | (32 + 1) + (32 + 1) = 66 WU |
| Merkle paths | 33 WU | 835 + 33 = 868 WU |

The checker rounds the number of roots up to a whole root, and reports 369.000 WU per hidden-key coin and 1228.000 per exposed-key coin. Its result for this protocol:

```json
{
 "passed": true,
 "lifetime_wu_per_coin": 662.778,
 "rush_blocks": 3.2e-05,
 "rush_block_days": 0.0,
 "rush_wu_per_coin": 0.0,
 "spend_wu_per_coin": 662.778,
 "hidden_wu_per_coin": 369.0,
 "exposed_wu_per_coin": 1228.0,
 "lifetime_block_days": 188.799,
 "live_hidden": true,
 "live_exposed": true,
 "safe_hidden": true,
 "safe_exposed": true,
 "needs_sunset_before_q": true,
 "needs_inclusion_within_d": true,
 "uses_pq_signature": false,
 "owner_steps_after_sunset": 2,
 "owners_acting_before_sunset": 0.342,
 "message": "no attack found in the model; owner's run accepted"
}
```

## Limits

- This is a result in the challenge's symbolic model. Hashes, keys and signatures are ideal objects there, and the two timing bounds are assumed. It is not a security proof for Bitcoin mainnet and not a claim that this is the lightest rule.
- One coin per key. Coins that share a key must be spent in one transaction.
- The rule is a soft fork that does not exist today.
- An exposed-key coin whose owner posts nothing before the sunset is not protected by this rule. Every exposed-key owner needs a Merkle path from whoever built the batch; with 67,108,864 coins under one root, that path is 26 hashes long.
- Spending takes two steps and a wait of `D` blocks, and the transaction cannot be changed after it is committed, so its fee is fixed in advance.
- After the spend, the coin's new output still needs a lock that is safe after `T_Q`.
