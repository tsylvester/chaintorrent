# Handoff discrepancy on `orchestrate@2b8095e5` after interrupted orchestration session

- **Kind:** handoff discrepancy
- **Source:** `orchestrate` session entry at `f19dc3c843f6fdba09aceb7fc7f571d2c5a12bc8` validating `.agent/handoffs/orchestrate@2b8095e5.md`:

  > `.agent/handoffs/orchestrate@2b8095e5.md` recorded exit commit `624fe32c` (`documentation: concrete-signature-ml-dsa-87/declaration`) before the prior session terminated abnormally from simultaneous `run-checks` dispatches after landing 6 further commits (`f48b0015` through `13458a7f`) plus owner commit `f19dc3c8`.
  > In addition to the post-`624fe32c` commits and worktrees (`corr-apply-at-rest-cipher-port`, `corr-apply-sig-port-decl`, `corr-apply-storage-port-decl`), `orchestrate@2b8095e5.md`'s exit draft retained already-landed report payloads (`gen-chain-port-declaration` landed at `9d21dc78`; `impl-chain-forms-port-port` landed at `bd277adc`) and already-resolved ledger item `filesystem-port-call-telemetry-test-loop-bound.md` (resolved at `6612f14b`), while omitting ledger items committed at `f403accb` and `f9d105ed` (`at-rest-cipher-port-infallible-constructors-and-clock-timestamps.md`, `signature-port-call-shrink-budget-loop-bound.md`, `signature-port-declaration-malformed-single-use-signing-material-generator.md`, `storage-port-declaration-malformed-transaction-request-generator.md`).
  > Per `docs/agents/process/orchestration/handoff.md` ("Entering a session"), `orchestrate@2b8095e5.md` was archived unchanged to `.agent/handoffs/archive/orchestrate@2b8095e5.md`, clean empty and mid-write interrupted worktrees were removed, completed/held worktrees were preserved in `.agent/worktrees/`, and session entry state at `f19dc3c8` was reconstructed directly from the committed graph walk and current owner-queue ledger.

- **Blocks:** none
- **Status:** `open`
- **Resolution:** pending owner acknowledgement.
