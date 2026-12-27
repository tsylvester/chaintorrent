# `IW-05` resolution alignment in `core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md`

- **Kind:** finding against a build-view entry
- **Status:** `open` (for `planning-correction` in an `orchestrate` session; zero `custody-port` or Milestone `#16a` API churn)
- **Source:** `author-document` (amend mode) on `docs/planning/technical-requirements.md` (`a35d60e4-6731-48ea-8109-ce7ca4d35460`), driven by concluded `docs/research/root-custody-recovery-ux-conclusion.md`.
- **Blocks:** `docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md`, `docs/planning/technical-requirements/README.md` (line 11), `docs/planning/milestones/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md`, `docs/planning/milestones/README.md` (line 12), `docs/planning/dependency-map/core-custody-identity-and-sponsored-submission-adapters.md`, and `docs/planning/dependency-map/README.md` (line 34) (refined rows / Move-and-Link entries owned by the build view).
- **Required update:**
  1. Close the `Open Owner Question / Pre-Authoring Gate — IW-05 Fresh-Profile root Custody Recovery UX` note, now resolved by `docs/research/root-custody-recovery-ux-conclusion.md` with zero `custody-port` or Milestone `#16a` API churn (`R-PORT-COMPAT`).
  2. Record the non-breaking downstream conformance check (`E-UX-05`) on `adapter-custody-keyring/adapter`: enforce `DeviceRole::Root` + `XA-02` local presence on `ReadCustodiedMaterial` (`9_u8`) for backup export.
- **Resolution:** (pending `planning-correction` in `orchestrate`)
