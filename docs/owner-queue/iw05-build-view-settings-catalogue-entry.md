# `IW-05` receipt/consent alignment in `pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`

- **Kind:** finding against a build-view entry
- **Status:** `open` (for `planning-correction` in an `orchestrate` session; zero API churn on `settings-catalogue`)
- **Source:** `author-document` (amend mode) on `docs/planning/technical-requirements.md` (`a35d60e4-6731-48ea-8109-ce7ca4d35460`), driven by `docs/research/root-custody-recovery-ux-conclusion.md`.
- **Blocks:** `docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`
- **Required update:** Keep zero API churn on `settings-catalogue` (`R-PORT-COMPAT`); note for alignment that secret-free `principal_id`-bound `BackupVerificationReceipt` (`v1`) is persisted in `Configuration` (`ST-04`), `ConsentItemIdentifier::RecoveryConfirmation` (`shown_at_install() == false`) is recorded in `consent_trace`, and forbidden recovery bypasses (`X-KIT-PLAINTEXT-PDF-BEARER`, `X-RCR-FSM-OFFLINE-BYPASS`, `X-UX-01`, `X-UX-03`) are unconditionally refused.
- **Resolution:** (pending `planning-correction` in `orchestrate`)
