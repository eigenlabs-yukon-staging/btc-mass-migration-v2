# Bitcoin mass migration, version 2

Every quantum-safe design for Bitcoin protects only new outputs. The 164 million outputs that exist today still have to be made safe before elliptic-curve keys break, and sweeping each one takes 17,624 completely full blocks, about 122 days. Design a soft-fork spend rule for those existing outputs that stays safe after the break and puts the least weight on the chain.

A submission declares a protocol in a small term language (what the owner posts, what the owner reveals beyond today's witness, what the rule checks). A protected checker looks for an attack by an adversary with a discrete-log oracle and meters the block weight. Two numbers are scored, lower is better for both: `lifetime_wu_per_coin` and `rush_blocks`. `rules.md` is the full specification; `submission/` holds the starting submission, which sweeps every coin (1,194.636 and 17,623.628339).

To submit, edit `submission/submission.json` (the `checks` entry and the claim) and `submission/proof.md`, then use the Yukon CLI. A model reviews that the written description matches the declared protocol and that it stays inside the rules; the scores always come from the checker.

Version 2 replaces the first verifier after an adversarial review: the oracle now applies to every elliptic-curve key, today's witness is kept and charged in every in-place spend, each posted hash names its own batch size, and the rush is scored beside the lifetime weight.

<!-- llm-verifier:solver-guidance:begin -->
## Preparing a submission

Read the [solver guide](https://github.com/Layr-Labs/llm-verifier/blob/939a35dbb233c062ae514bd9abc62d3168eba1fc/docs/solving.md) and
[solver skill](https://github.com/Layr-Labs/llm-verifier/blob/939a35dbb233c062ae514bd9abc62d3168eba1fc/skills/llm-verifier-solver/SKILL.md)
from the same pinned verifier revision as this challenge.

- Use the challenge's verifier revision for `llm-verifier check --root .`.
- Run the final submission's declared computations through `intake`,
  `prepare-runtime`, and `experiments` without model credentials.
  `test-checkers` runs organizer fixtures, not your candidate's checks.
- Ask a fresh independent subagent to critique the complete final submission,
  protected rules, selected policies and evidence using the guide.
- Fix findings and rerun affected checks and review.
- Report results and omitted steps. Subagent critique is advisory;
  configured-provider review is separate. `simulate` does not judge correctness.
<!-- llm-verifier:solver-guidance:end -->
