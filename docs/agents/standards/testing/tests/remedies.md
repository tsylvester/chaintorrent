# Applying a remedy

Part of [Tests](../tests.md).

A **block remedy** is an instruction to correct one existing test block.

Two things produce one, and they are not interchangeable:

- **An audit** ([Test derangements](derangements.md)) — the block passes but could not have failed, or its header and body disagree. The evidence is the probe result.
- **A failure diagnosis** — the block fails, and the root cause is the block rather than the source: a stale expectation after a `@vN` tag update, or an assertion that never matched the folder's module documentation. The evidence is the failure output and the requirement or branch tag the block misstates.

A remedy from either producer carries three things forward: **the block's location**, **the contract and `Covers:` tags it should prove**, and **what must change** for it to prove it. A remedy missing any of the three is not actionable, and the receiving step halts rather than inventing the difference (see [discovery-halt](../../../process/turn/discovery-halt.md)).

An audit does not edit; a failure diagnosis is applied by the run that made it where its role's product holds the block, and otherwise in a later step. A remedy is governed by two rules:

**A corrected block is fixed where it sits.** Rewrite the defective block in place rather than appending a corrected copy below it.

**A misplaced test moves; it is not rewritten.** Layer misplacement and subject misplacement relocate the block to its owning scope or folder.
