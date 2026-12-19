# Discovery report: `refine` role lacks `mkdir` in `.agent/terminal-guard/allowlist.json` to create `docs/planning/{technical-requirements,milestones}/` sibling directories

- **Kind:** discovery report
- **Source:** `refine-host-cas-custody-settlement-stage-ports` (`refine` on milestone `Host, CAS, custody, settlement, and application-stage family ports` in `.agent/worktrees/refine-host-cas-custody-settlement-stage-ports`):

  > # Discovery Report — `refine` Halt
  >
  > **Role:** `refine` (`docs/agents/process/roles/planning/refine.md`) · **Mode:** Builder  
  > **Selection:** Milestone `Host, CAS, custody, settlement, and application-stage family ports` in worktree `I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports`  
  > **Worktree state:** Unmodified (zero files created or edited).
  >
  > ## Discovery
  >
  > 1. **Missing sibling entry directories under `docs/planning/`.**
  >    - `glob` over `I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports\docs\planning\**\*` returned only `docs/planning/`, `docs/planning/dependency-map/`, and `docs/planning/features/`.
  >    - Neither `docs/planning/technical-requirements/` nor `docs/planning/milestones/` exists in the worktree yet.
  > 2. **File tool cannot create missing parent directories.**
  >    - Attempting to create the first unit of `docs/planning/technical-requirements/README.md` via `create` failed with:
  >      `Parent directory I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports\docs\planning\technical-requirements does not exist. You need to create it before creating the file.`
  > 3. **Terminal guard denies `mkdir` for the `refine` role.**
  >    - Invoking `mkdir I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports\docs\planning\technical-requirements` via `powershell` was denied by the `preToolUse` hook (`hook exited with code 2`).
  >    - Reading `I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports\.agent\terminal-guard\allowlist.json` confirmed that while `mkdir` is the policy's explicitly admitted exception for creating empty directories that file tools cannot create, `"roles"` lists `"mkdir"` only for `correction`, `frame`, `implement`, `plan`, and `revise` — `"refine"` has no entry in `"roles"`.
  >    - `.agent/terminal-guard/allowlist.json` lies outside `refine`'s write scope (`docs/planning/` only).
  > 4. **No planning-document or Entry-milestone source conflict was found.**
  >    - All 26 family-port packages in the milestone's Scope (`platform-paths-port`, `ipc-port`, `lifecycle-port`, `credential-store-port`, `firewall-port`, `artifact-verifier-port`, `redirect-port`, `cas-port`, `package-host-port`, `ingest-port`, `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`, `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`, `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`), their Entry milestone module documentation (`boundary-wrappers`, `protocol-products`, `idempotency-store-port`, `filesystem-port`, `seed-host-port`, `cipher-port`, `sidecar-stage-port`), and every cited Exit requirement identifier are consistent across `docs/planning/milestones.md`, `docs/planning/technical-requirements.md`, `docs/planning/system-architecture.md`, `docs/planning/dependency-map.md`, and `docs/planning/dependency-map/*.md`.
  >
  > ## Impact
  >
  > - `.cursor/commands/refine.prompt.md` and `docs/agents/process/roles/planning/refine.md` require `refine` to write:
  >   - `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` and `docs/planning/technical-requirements/README.md` first (before refining documents that cite it), and
  >   - `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md` and `docs/planning/milestones/README.md`.
  > - Without existing `docs/planning/technical-requirements/` and `docs/planning/milestones/` directories (or `"mkdir"` admitted for `refine`), this run cannot write the required sibling entries in dependency order without violating the role's write scope or skipping required products.
  >
  > ## Proposed Update
  >
  > Apply the compliant fix outside `refine`'s write scope before re-dispatching `refine` on this worktree:
  >
  > 1. **Admit `mkdir` for `refine` in `.agent/terminal-guard/allowlist.json`** by adding `"refine": ["mkdir"]` under `"roles"` (matching `correction`, `frame`, `implement`, `plan`, and `revise` so `refine` can create missing sibling directories under `docs/planning/` as Move-and-link requires — or, for this worktree, create the two empty directories `docs/planning/technical-requirements` and `docs/planning/milestones` in the root session before re-dispatching `refine`).
  > 2. **Re-dispatch `refine`** on `Host, CAS, custody, settlement, and application-stage family ports` in `I:\Coding\ChainTorrent\.agent\worktrees\refine-host-cas-custody-settlement-stage-ports`.

- **Blocks:** `milestone Host, CAS, custody, settlement, and application-stage family ports`
- **Status:** `open`
- **Resolution:** pending owner update to `.agent/terminal-guard/allowlist.json` (`"refine": ["mkdir"]`).
