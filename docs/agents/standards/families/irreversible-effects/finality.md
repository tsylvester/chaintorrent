# Finality modes and later refusals

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Finality modes and later refusals.** Each irreversible member declares one finality mode:
  - *Compensable* — declares both an idempotent finalizer for pipeline completion and an idempotent compensation for later refusal, marking its effect provisional to outside readers until finalized or compensated;
  - *Resumable* — idempotent under its key and retried to completion once begun;
  - *Terminal* — neither resumable nor compensable.
  For every stage capable of raising a post-admission refusal, the fold refuses the plan unless every other irreversible stage not strictly downstream of it is *compensable* with both finalizer and compensation wired in the plan (and if that stage's refusal can follow its own effect, the stage itself must be *compensable* with both wired). *Resumable* and *terminal* stages therefore stand strictly downstream of every other refusal-capable stage; a *terminal* stage is the point past which the run no longer refuses, and *resumable* stages complete the run after it.
