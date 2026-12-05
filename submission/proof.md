# Starting submission: sweep every coin

## The protocol

Both classes use `sweep`. Before the sunset height `S`, the owner of each legacy coin spends it with an ordinary elliptic-curve signature into a new output locked by a post-quantum key. Later the owner spends that output with a post-quantum signature. No rule for legacy outputs is added, no entry is posted, and no witness field is declared.

## Why the checker's adversary fails

The sweep happens before `S`, and the model takes `S` to precede `T_Q`. Until `T_Q` the adversary has no discrete-log oracle and cannot forge the elliptic-curve signature, so it cannot spend the coin first. After the sweep the coin sits behind a post-quantum key, and the adversary cannot forge `PQSIG` without that key. The owner's own run is the two ordinary spends, so the protocol is live.

Timing assumptions used: the sunset precedes `T_Q` (`needs_sunset_before_q` is true). Inclusion within `D` blocks is not used.

## The cost, from the table in rules.md

| | hidden (107,964,393 coins) | exposed (56,115,231 coins) |
|---|---|---|
| Before `S`: today's input + new 43-byte output | 272 + 172 = 444 WU | 230 + 172 = 402 WU |
| Later spend: input skeleton 164 + 1 + (548 + 3) + (48 + 1) | 765 WU | 765 WU |
| Lifetime | 1,209 WU | 1,167 WU |

Weight before `S`: 107,964,393 × 444 + 56,115,231 × 402 = 70,494,513,354 WU. Divided by 4,000,000 WU a block, that is 17,623.628339 completely full blocks, or 122.386 days.

Lifetime weight: 107,964,393 × 1,209 + 56,115,231 × 1,167 = 196,015,425,714 WU. Divided by 164,079,624 coins, that is 1,194.636 WU per coin.

The checker computes these numbers itself; they are repeated here only so a reader can follow them.

## Limits

This is the default plan, stated as the baseline to beat. It says nothing about whether owners will act in time, about coins whose keys are lost, or about real security levels.
