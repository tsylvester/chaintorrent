# Missing `REQ-ID` citations on five `Proves` rows in `docs/planning/dependency-map/ledger-and-swarm-ports.md`

- **Kind:** finding against a build-view entry
- **Source:** `gen-chain-port-error` (`generate` on `chain-port/error`) and `gen-seed-host-port-acceptance` (`generate` on `seed-host-port/acceptance`):
  > Five source-unit rows in `docs/planning/dependency-map/ledger-and-swarm-ports.md` carry prose-only `Proves` cells without `REQ-ID` requirement citations, blocking `generate` and causing `walk` mismatch against `milestones.md` and `technical-requirements.md`:
  > 1. `chain-port/error` (line 43): cite `IC-05, XA-04, XA-06` (`IC-05, XA-04, XA-06 distinct pre-fold service-declaration vs post-admission chain failure and quorum refusal fidelity`), and align `chain-port` entries in `milestones.md` and `technical-requirements.md` to include `IC-05` and `XA-04` alongside `XA-06`.
  > 2. `chain-port/call` (line 46): cite `LC-01 to LC-13, FF-04, CD-04, LI-01, XA-06, R10, BS20, BS36` on `chain-port/call`'s `Proves` cell.
  > 3. `storage-port/acceptance` (line 52): cite `IC-05, XA-03, SW-05` (`IC-05, XA-03, SW-05 pre-run and receipt storage form check`).
  > 4. `discovery-port/acceptance` (line 64): cite `IC-05, SW-02, BS16, BS20` (`IC-05, SW-02, BS16, BS20 pre-run and receipt discovery form check`).
  > 5. `seed-host-port/acceptance` (line 72): cite `IC-05, SW-03, SW-04, SW-05, SW-07, PR-05` (`IC-05, SW-03, SW-04, SW-05, SW-07, PR-05 pre-run and receipt seed-host form check`).
- **Blocks:** `packages/chain-port/src/error`, `packages/chain-port/src/call`, `packages/storage-port/src/acceptance`, `packages/discovery-port/src/acceptance`, `packages/seed-host-port/src/acceptance`
- **Status:** `open`
- **Resolution:** Ready for `planning-correction` as soon as the in-flight `planning-correction` run (`pcorr-system-arch-async-ports`) completes and commits.
