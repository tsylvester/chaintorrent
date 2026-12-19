# Proposed correction: add `ProcessClock` to `at-rest-cipher-port/declaration` and `OperatorEscalationInnerDependencyKind` (`IdempotencyStore`, `ProcessClock`) to `operator-escalation-port/declaration`

- **Kind:** proposed correction
- **Source:** `refine-remaining-concretes` (`refine` on milestone `Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages` in `.agent/worktrees/refine-remaining-concretes`) and `corr-propose-remaining-concretes` (`correction` on the discovery report):

  > ### Discovery (`refine-remaining-concretes`)
  >
  > Inspecting the built Entry-milestone module documentation for the milestone `Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages` surfaced two built family-port declaration folders whose contracts conflict with or omit declarations required by source units in this milestone:
  >
  > 1. **`packages/at-rest-cipher-port/src/declaration` lacks `ProcessClock` in `AtRestInnerDependencyKind` and in `AtRestCipherDeclaration::canonical_for_member` (`adapter-at-rest-cipher-aes-gcm`).**
  >    - `packages/at-rest-cipher-port/src/port/mod.rs` (`CR-07@v2`, `IW-05@v2`) requires every `IAtRestCipherPort` implementer (`adapter-at-rest-cipher-aes-gcm`) to accept `call_started_at_unix_millis: u64` on `AtRestCipherPayload` and emit `completed_at_unix_millis: u64 >= MIN_ISSUED_AT_UNIX_MILLIS` on `AtRestSealOutput`, `AtRestOpenOutput`, and `AtRestEraseOutput`, specifying: *"process-boundary adapters invoking async inner ports (such as `entropy-port` and `clock-port`)"* and *"every returned output carries an injected `clock-port`-issued `completed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` with zero OS clock reads (`CR-07@v2`, `IW-05@v2`)."*
  >    - In `packages/at-rest-cipher-port/src/declaration/mod.rs` (`CR-07@v3`, `IW-05@v3`), `AtRestInnerDependencyKind` defines only `ProcessEntropy` (`"process_entropy"`, wire code `1_u8`), and `AtRestCipherDeclaration::canonical_for_member` (`AtRestCipherIdentifier::Aes256Gcm`) sets `declared_inner_dependencies` to `[AtRestInnerDependencyKind::ProcessEntropy]` alone.
  >
  > 2. **`packages/operator-escalation-port/src/declaration` forbids inner family selections on `OperatorEscalationMemberDeclaration`, contradicting `adapter-operator-escalation-ipc`.**
  >    - `docs/planning/dependency-map/cryptographic-and-process-concretes.md` declares `adapter-operator-escalation-ipc` as depending on `idempotency-store-port`, and `packages/operator-escalation-port/src/port/mod.rs` (`XA-04`, `RO-05`) mandates internal lease acquisition/replay in `escalate_incident` plus `OperatorEscalationReceiptView { ..., recorded_at_unix_millis: u64 }` (`>= idempotency_key.issued_at_unix_millis()`) on both `escalate_incident` and `reconcile_incident` with zero direct OS clock reads (requiring injected `clock-port` alongside `idempotency-store-port`).
  >    - Yet `packages/operator-escalation-port/src/declaration/mod.rs` hardcodes `has_inner_family_selections: false`, rejects `has_inner_family_selections: true` with `Err(OperatorEscalationDeclarationError::InnerFamilySelectionsForbiddenOnLeafPort)`, and provides no closed inner-dependency declaration type on `OperatorEscalationMemberDeclaration`.
  >
  > ### Proposed Planning Update (`corr-propose-remaining-concretes`)
  >
  > #### 1. Planning-Document and Research-Area Edits (ordered upstream -> downstream)
  > 1. **`docs/planning/system-architecture.md`** *(chain document — applying this edit also routes an owner-queue item naming `docs/planning/system-architecture.md` as an upstream change for `orchestrate-planning`)*:
  >    - In the Family Ports table, update the `at-rest-cipher-port` row (line 180) adapter column from `` `adapter-at-rest-cipher-aes-gcm` (`aes-gcm` over `entropy-port`) `` to `` `adapter-at-rest-cipher-aes-gcm` (`aes-gcm` over `entropy-port`, `clock-port`) ``.
  >    - In the same table, update the `operator-escalation-port` row (line 181) adapter column from `` `adapter-operator-escalation-ipc` `` to `` `adapter-operator-escalation-ipc` (over `idempotency-store-port`, `clock-port`) ``.
  > 2. **`docs/planning/dependency-map/cryptographic-and-process-concretes.md`** *(cites `docs/planning/system-architecture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)*:
  >    - Under `### Import: clock-port` (line 46), update `Consumed by:` from `` `adapter-clock-os`, `adapter-idempotency-store-redb` `` to `` `adapter-clock-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc` ``.
  >    - In `## Components`, update `adapter-at-rest-cipher-aes-gcm` (line 109) `Depends on` to `[boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port)`.
  >    - In `## Components`, update `adapter-operator-escalation-ipc` (line 110) `Depends on` to `[boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port)`.
  > 3. **`docs/research/`**: None.
  >
  > #### 2. Package Build-Manifest (`Cargo.toml`) and Package-Root (`src/lib.rs`) Updates
  > - None on `packages/at-rest-cipher-port` or `packages/operator-escalation-port` (closed inner-dependency enums live in `declaration` without adding port dependencies to the family port crates).
  >
  > #### 3. Module-Documentation Updates — Item 1 (`packages/at-rest-cipher-port/src/declaration/mod.rs`, not coupled)
  > - **`Requirements:`:** Bump `CR-07@v3` -> `CR-07@v4` and `IW-05@v3` -> `IW-05@v4`.
  > - **Architectural surface updates:**
  >   - Extend `AtRestInnerDependencyKind` (`ALL: [Self; 2]` in ascending `Ord` and `wire_code` order under `AtRestCipherDomain::InnerDependency`) with `ProcessClock`, spelling `"process_clock"`, wire code `2_u8`, alongside `ProcessEntropy` (`"process_entropy"`, `1_u8`).
  >   - Update `AtRestCipherDeclaration::canonical_for_member` (`AtRestCipherIdentifier::Aes256Gcm`) and `test-support` declaration builders so `declared_inner_dependencies` defaults to `BTreeSet::from(AtRestInnerDependencyKind::ALL)` (`{ ProcessEntropy, ProcessClock }`), keeping `try_new` accepting any `BTreeSet<AtRestInnerDependencyKind>`.
  > - **Branch contract tag versions:**
  >   - `BRANCH-IDENTIFIER-SPELLING` -> `BRANCH-IDENTIFIER-SPELLING@v2`
  >   - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME` -> `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2`
  >   - `BRANCH-IDENTIFIER-WIRE-CODE` -> `BRANCH-IDENTIFIER-WIRE-CODE@v2`
  >   - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE` -> `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2`
  >   - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE` -> `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2`
  >   - `BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v2` -> `BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v3`
  >   - `BRANCH-DECLARATION-CONFORMANCE-SUCCESS@v2` -> `BRANCH-DECLARATION-CONFORMANCE-SUCCESS@v3`
  >   - `BRANCH-CLOSED-SET-ORDER@v2` -> `BRANCH-CLOSED-SET-ORDER@v3`
  >
  > #### 4. Module-Documentation Updates — Item 2 (`packages/operator-escalation-port`)
  > - **Coupled revision set (5 folders, where built):** `[`crate::declaration`]`, `[`crate::acceptance`]`, `[`crate::call`]`, `[`crate::reconcile`]`, and `[`crate::port_substitute`]` (note: `reconcile` and `port_substitute` are currently plan-only; built folders in the set carry `Coupled:` naming the built folders of the set that change signatures together, while plan-only `reconcile` and `port_substitute` update their module documentation before `implement`). `packages/operator-escalation-port/src/port/mod.rs` receives a non-coupled documentation update (`XA-04@v2`, `RO-05@v2`); `error` is unchanged.
  > - **`packages/operator-escalation-port/src/declaration/mod.rs`:**
  >   - **`Requirements:`:** Bump `XA-04@v2` -> `XA-04@v3` and `RO-05` -> `RO-05@v2`.
  >   - **Architectural surface updates:**
  >     - Extend `OperatorEscalationDomain` from 17 to 18 variants (`1_u8..=18_u8`): add `InnerDependency` (`"inner_dependency"`, `18_u8`).
  >     - Add closed `OperatorEscalationInnerDependencyKind` (`IdempotencyStore` `"idempotency_store"` `1_u8`, `ProcessClock` `"process_clock"` `2_u8`, `ALL: [Self; 2]`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `OperatorEscalationInnerDependencyKindAdmissionReturn`), re-exported from `declaration::mod`.
  >     - Replace `pub has_inner_family_selections: bool` with `pub declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` on `OperatorEscalationMemberDeclarationParams` (and its `*Overrides`, defaulting to `BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)`); add `pub declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` to `OperatorEscalationTypedDeclarationParams` (and its `*Overrides`).
  >     - Remove `OperatorEscalationDeclarationError::InnerFamilySelectionsForbiddenOnLeafPort`.
  >     - Store `declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` on `OperatorEscalationMemberDeclaration`, expose `declared_inner_dependencies(&self) -> &BTreeSet<OperatorEscalationInnerDependencyKind>`, project `has_inner_family_selections(&self) -> bool` as `!self.declared_inner_dependencies.is_empty()`, populate `BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)` on `OperatorEscalationIdentifier::Ipc::{canonical_declaration_params, canonical_declaration}`, and include `OperatorEscalationInnerDependencyKind` and `OperatorEscalationDomain::InnerDependency` in `fuzz/fuzz_targets/declaration.rs`.
  >   - **Branch contract tag updates:**
  >     - Version `BRANCH-CLOSED-ENUM-NAME-SPELLING`, `BRANCH-CLOSED-ENUM-WIRE-CODE`, `BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED`, `BRANCH-CLOSED-ENUM-TRY-FROM-NAME-REFUSED`, `BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED`, `BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-REFUSED`, `BRANCH-CANONICAL-DECLARATION-PARAMS-IPC`, `BRANCH-CANONICAL-DECLARATION-IPC`, `BRANCH-DECLARATION-TRY-NEW-VALID`, `BRANCH-DECLARATION-NEW`, `BRANCH-DECLARATION-INSPECT-PROPERTIES`, `BRANCH-ERROR-DISPLAY-SECRET-FREE`, and `BRANCH-ERROR-SOURCE-NONE` to `@v2`; version `BRANCH-CLOSED-SET-ORDER@v2` -> `BRANCH-CLOSED-SET-ORDER@v3`; remove `BRANCH-DECLARATION-TRY-NEW-INNER-SELECTIONS-REFUSED`.
  > - **`packages/operator-escalation-port/src/port/mod.rs` (not coupled):** Bump `XA-04` -> `XA-04@v2`, `RO-05` -> `RO-05@v2`, and document in the implementer contract that adapters declaring `IdempotencyStore` delegate `escalate_incident` lease/fencing/replay to injected `idempotency-store-port/call` and adapters declaring `ProcessClock` obtain `recorded_at_unix_millis >= idempotency_key.issued_at_unix_millis()` on both `escalate_incident` and `reconcile_incident` strictly from injected `clock-port/call` with zero OS clock reads.
  > - **`packages/operator-escalation-port/src/{acceptance,call,reconcile,port_substitute}/mod.rs`:** Bump `XA-04` -> `XA-04@v2` and update `OperatorEscalationMemberDeclarationParams` / `OperatorEscalationTypedDeclarationParams` references (`Coupled:` across built `{declaration,acceptance,call}` plus `{reconcile,port_substitute}` if built before release).

- **Blocks:** milestone `Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages` (`refine`)
- **Status:** `released`
- **Resolution:** approved and released by owner; queued behind active `rev-at-rest-cipher-port` coupled revision commit on `packages/at-rest-cipher-port/src/declaration/mod.rs`.
