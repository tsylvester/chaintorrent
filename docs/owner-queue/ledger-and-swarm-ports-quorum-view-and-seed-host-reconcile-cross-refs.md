# Finding against build-view entry: `chain-port/quorum_view` and `seed-host-port/reconcile` in `docs/planning/dependency-map/ledger-and-swarm-ports.md` omit required intra-package `port`/`acceptance` edges

- **Kind:** finding against a build-view entry
- **Source:** `amend-dependency-map` / `val-doc-dependency-map` (`author-document` and `validate-document` on regenerated `dependency_map`, carried forward from `.agent/handoffs/archive/orchestrate-planning@43802fa6.md` per `docs/agents/standards/planning/planning-documents/authoring.md` "Move and link"):

  > - `docs/planning/dependency-map/ledger-and-swarm-ports.md` line 51 (`chain-port/quorum_view` refined source-unit row) and lines 101–103 (`subgraph chain_storage` Mermaid diagram): `chain-port/quorum_view` invokes `chain-port/call` and `clock-port/call`, and because `docs/agents/standards/structure/boundaries/flat-folders.md` prohibits barrel re-exports in `call` folders, constructing `call_chain` requests/operation-slot forms, inspecting `IChainPort` outputs, and testing quorum views with stateful substitutes requires `chain-port/port`, `chain-port/acceptance`, and `chain-port/port_substitute` alongside `chain-port/declaration`, `chain-port/error`, `chain-port/call`, `[boundary-wrappers](#import-boundary-wrappers)`, `[protocol-products](#import-protocol-products)`, and `[clock-port](#import-clock-port)`.
  > - `docs/planning/dependency-map/ledger-and-swarm-ports.md` line 74 (`seed-host-port/reconcile` refined source-unit row) and lines 120–122 (`subgraph swarm_ports` Mermaid diagram): under `docs/agents/standards/families/acceptance-and-fold.md`, `docs/agents/standards/best-practices/knowledge/one-source-of-truth.md`, and `docs/agents/standards/structure/boundaries/flat-folders.md`, `seed-host-port/reconcile` must decide `SeedHostDeclaration` and `SeedHostStagePlanParams` admission through `seed-host-port/acceptance` before invoking `idempotency-store-port/call` (matching `filesystem-port/reconcile` and `operator-escalation-port/reconcile` in `docs/planning/dependency-map/process-and-custody-ports.md`), and `packages/seed-host-port/src/reconcile/mod.rs` must cross-reference `crate::acceptance`, `idempotency_store_port::port`, `idempotency_store_port::acceptance`, and `cfg_attr(any(test, feature = "test-support"), doc = ...)` `idempotency_store_port::port_substitute`.
  >
  > ### Handoff (`docs/planning/dependency-map/ledger-and-swarm-ports.md`)
  >
  > - Replace:
  >   `| `chain-port/quorum_view` | Family: lock-free-across-`await` 2-of-3 quorum view aggregation across configured `Base` or `Chain_PQ` RPC endpoints at a common settlement reference within `τ_soft` via `clock-port/call` | `chain-port/declaration`, `chain-port/error`, `chain-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port) | XA-06, BS36 quorum authorization and event view failing closed on divergence or staleness |`
  >   with:
  >   `| `chain-port/quorum_view` | Family: lock-free-across-`await` 2-of-3 quorum view aggregation across configured `Base` or `Chain_PQ` RPC endpoints at a common settlement reference within `τ_soft` via `clock-port/call` | `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, `chain-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port) | XA-06, BS36 quorum authorization and event view failing closed on divergence or staleness |`
  > - Replace:
  >   `| `seed-host-port/reconcile` | Family: lapsed-lease seed-host custody reconciliation entrypoint over `idempotency-store-port/call` and `ISeedHostPort` | `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SW-03 crash-safe seeding custody reconciliation |`
  >   with:
  >   `| `seed-host-port/reconcile` | Family: lapsed-lease seed-host custody reconciliation entrypoint over `idempotency-store-port/call` and `ISeedHostPort` | `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SW-03 crash-safe seeding custody reconciliation |`
  > - In `subgraph chain_storage` Mermaid diagram, replace:
  >   ```text
  >         ch_d["chain-port/declaration"] --> ch_e["chain-port/error"] --> ch_p["chain-port/port"] --> ch_c["chain-port/call"] --> ch_q["chain-port/quorum_view"]
  >         ch_d --> ch_a["chain-port/acceptance"] --> ch_c
  >         ch_c --> ch_s["chain-port/port_substitute"]
  >   ```
  >   with:
  >   ```text
  >         ch_d["chain-port/declaration"] --> ch_e["chain-port/error"] --> ch_p["chain-port/port"] --> ch_c["chain-port/call"] --> ch_q["chain-port/quorum_view"]
  >         ch_d --> ch_a["chain-port/acceptance"] --> ch_c
  >         ch_c --> ch_s["chain-port/port_substitute"] --> ch_q
  >         ch_p --> ch_q
  >         ch_a --> ch_q
  >   ```
  > - In `subgraph swarm_ports` Mermaid diagram, replace:
  >   ```text
  >         sh_d["seed-host-port/declaration"] --> sh_e["seed-host-port/error"] --> sh_p["seed-host-port/port"] --> sh_c["seed-host-port/call"] --> sh_s["seed-host-port/port_substitute"]
  >         sh_d --> sh_a["seed-host-port/acceptance"] --> sh_c
  >         sh_p --> sh_r["seed-host-port/reconcile"] --> sh_s
  >   ```
  >   with:
  >   ```text
  >         sh_d["seed-host-port/declaration"] --> sh_e["seed-host-port/error"] --> sh_p["seed-host-port/port"] --> sh_c["seed-host-port/call"] --> sh_s["seed-host-port/port_substitute"]
  >         sh_d --> sh_a["seed-host-port/acceptance"] --> sh_c
  >         sh_p --> sh_r["seed-host-port/reconcile"] --> sh_s
  >         sh_a --> sh_r
  >   ```

- **Blocks:** `packages/chain-port/src/quorum_view` (`chain-port/quorum_view`), `packages/seed-host-port/src/reconcile` (`seed-host-port/reconcile`), and `packages/seed-host-port/src/port_substitute` (`seed-host-port/port_substitute`)
- **Status:** `open`
- **Resolution:** Pending `planning-correction` (and matching `plan` / `correction` module-root cross-reference updates on `packages/chain-port/src/quorum_view/mod.rs` and `packages/seed-host-port/src/reconcile/mod.rs`) in an `orchestrate` session.
