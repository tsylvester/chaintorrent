# Proposed correction: derive `PartialOrd` and `Ord` on `PrincipalId` and `Caip2ChainId` in `protocol-products`

- **Kind:** proposed correction
- **Source:** `impl-chain-port-declaration` (`implement` on `packages/chain-port/src/declaration`) routed through `corr-protocol-products-ord` (`correction` on `protocol-products/deployment_identity` and `protocol-products/intent_and_voucher_forms`):

  Verbatim `implement` discovery report (`impl-chain-port-declaration`):
  > ### Discovery Report (`implement` halt — route to `correction`)
  >
  > - **Built folders with upstream defects:**
  >   - `packages/protocol-products/src/deployment_identity` (`protocol-products/deployment_identity`): `PrincipalId` lacks derived `PartialOrd` and `Ord`.
  >   - `packages/protocol-products/src/intent_and_voucher_forms` (`protocol-products/intent_and_voucher_forms`): `Caip2ChainId` lacks derived `PartialOrd` and `Ord`.
  > - **Test runs executed:** `0` (halted before first write per `docs/agents/standards/code/types/closed-set-ordering.md` and `docs/agents/process/turn/discovery-halt.md`; worktree `.agent/worktrees/impl-chain-port-declaration` untouched).
  >
  > #### Discovery
  >
  > - In `packages/chain-port/src/declaration/mod.rs`:
  >   - `ChainContractTargetScope` (lines 65–66) declares `AllowlistedPrincipals(BTreeSet<PrincipalId>)` and `BRANCH-SCOPE-CONTAINMENT-CHECKS` (line 184) requires `BTreeSet` membership and `BTreeSet::is_subset` containment over `PrincipalId`.
  >   - `ChainContractTargetScope`, `ChainNamespaceTargetScope`, `ChainAccessScope` (carrying `caip2_chain_id: Caip2ChainId` and `contract_scope: ChainContractTargetScope`), `BaseServiceCapabilities` (carrying `caip2_chain_id: Caip2ChainId`, `registry_contract: PrincipalId`, and `adapter_registry_contract: PrincipalId`), `ChainPqServiceCapabilities` (carrying `caip2_chain_id: Caip2ChainId`, `registry_contract: PrincipalId`, and `adapter_registry_contract: PrincipalId`), `ChainServiceCapabilities`, `ChainMemberDeclaration`, and `ChainStagePlanParams` (lines 65–85, 143–144, and `BRANCH-CLOSED-SET-ORDER` at lines 374–376) are all declared to derive `Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash`.
  > - Inspecting the upstream built folders on disk and searching with `grep`:
  >   - Search pattern `impl (PartialOrd|Ord) for|struct (PrincipalId|Caip2ChainId|MerkleRoot)\b` across `packages/protocol-products/src` and pattern `PartialOrd|\bOrd\b` across `packages/protocol-products/src/deployment_identity` and `packages/protocol-products/src/intent_and_voucher_forms` confirmed:
  >     1. `protocol_products::deployment_identity::PrincipalId` (`packages/protocol-products/src/deployment_identity/interface.rs`, line 387) derives `Clone, Debug, PartialEq, Eq, Hash` and lacks `PartialOrd` and `Ord`.
  >     2. `protocol_products::intent_and_voucher_forms::Caip2ChainId` (`packages/protocol-products/src/intent_and_voucher_forms/interface.rs`, line 296) derives `Clone, Debug, PartialEq, Eq, Hash` and lacks `PartialOrd` and `Ord`.
  > - Per `docs/agents/standards/code/types/closed-set-ordering.md` ("When the bound is missing"), hand-writing `Ord`, replacing `BTreeSet<PrincipalId>` with `Vec` or `HashSet`, or wrapping upstream types in local ordering newtypes is forbidden; when another built folder owns a type lacking `PartialOrd` and `Ord`, the run must report the owning folder, the type, and the missing derives and halt.
  >
  > #### Impact
  >
  > - Blocks `packages/chain-port/src/declaration` (`chain-port/declaration`) from constructing/querying `BTreeSet<PrincipalId>` and deriving `PartialOrd, Ord` across `ChainContractTargetScope`, `ChainAccessScope`, `BaseServiceCapabilities`, `ChainPqServiceCapabilities`, `ChainServiceCapabilities`, `ChainMemberDeclaration`, and `ChainStagePlanParams`.
  > - Transitively blocks downstream `chain-port` folders, including `packages/chain-port/src/acceptance` (`ChainAcceptanceParams` at `packages/chain-port/src/acceptance/mod.rs` line 25 derives `PartialOrd, Ord` over `ChainMemberDeclaration` and `ChainStagePlanParams`), `error`, `port`, `call`, `quorum_view`, and `port_substitute`.
  > - Every private field of both upstream structs already implements `PartialOrd + Ord` in canonical order (`PrincipalId` holds `(form_descriptor: PrincipalIdFormDescriptor, encoding: Vec<u8>)` over fixed-width `1`-byte-versioned canonical big-endian ABI words; `Caip2ChainId` holds `(namespace: Caip2ChainNamespace, chain_id: u64, reference: String, caip2_text: String)` ordering by `(namespace, chain_id)`), so deriving `PartialOrd, Ord` on both types is purely additive for existing consumers.

  Verbatim `correction` proposed planning update (`corr-protocol-products-ord`):
  > ### Proposed Planning Update (Route: Owner Queue — Kind: `proposed correction`)
  >
  > - **Route:** owner queue (`docs/owner-queue/`), kind `proposed correction`, derived from the `implement` discovery report on `packages/chain-port/src/declaration` (`chain-port/declaration`).
  > - **Blocks:** `chain-port/declaration` (and transitively `chain-port/acceptance`, `chain-port/error`, `chain-port/port`, `chain-port/call`, `chain-port/quorum_view`, and `chain-port/port_substitute`).
  > - **Affected built folders:**
  >   - `packages/protocol-products/src/deployment_identity` (`protocol-products/deployment_identity`)
  >   - `packages/protocol-products/src/intent_and_voucher_forms` (`protocol-products/intent_and_voucher_forms`)
  >
  > #### Planning-Document (`docs/planning`) and Research-Area (`docs/research`) Changes
  >
  > - **`docs/planning` edits:** none. Every source-unit row, milestone entry, dependency list, and requirement mapping in `docs/planning/dependency-map/foundation-and-core-primitives.md`, `docs/planning/milestones.md`, `docs/planning/technical-requirements.md`, `docs/planning/system-architecture.md`, `docs/planning/product-requirements.md`, and `docs/planning/master-plan.md` already conforms without change.
  > - **`docs/research` changes for `research-walk`:** none. Deriving canonical `PartialOrd` and `Ord` on `PrincipalId` (`LC-04`, `IC-05`) and `Caip2ChainId` (`BS32`) follows directly from `docs/agents/standards/code/types/closed-set-ordering.md` with zero conflict against any research conclusion or requirement file.
  >
  > #### Package Build-Manifest and Package-Root Changes
  >
  > - **`packages/protocol-products/Cargo.toml`:** none (`PartialOrd` and `Ord` come from `core::cmp` / `std::cmp` with zero crate or feature additions).
  > - **`packages/protocol-products/src/lib.rs`:** none (`pub mod deployment_identity;` and `pub mod intent_and_voucher_forms;` are already declared at the package root).
  >
  > #### Coupled Revision Set Determination
  >
  > - **Coupled revision set:** **No** (omit any `Coupled:` line in both folders' module documentation).
  > - Adding derived `PartialOrd` and `Ord` to `PrincipalId` in `protocol-products/deployment_identity` and to `Caip2ChainId` in `protocol-products/intent_and_voucher_forms` is purely additive on distinct types whose private fields already implement `PartialOrd + Ord`. Neither folder's revision alters an existing signature or breaks compilation or tests of the other folder or any other built folder, so each folder revises and lands in its own single-folder revision commit in acyclic dependency order (`protocol-products/deployment_identity`, then `protocol-products/intent_and_voucher_forms`).
  >
  > #### Folder Update — `packages/protocol-products/src/deployment_identity` (`protocol-products/deployment_identity`)
  >
  > - **Module-documentation cross-references (`packages/protocol-products/src/deployment_identity/mod.rs`):** unchanged (`[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`canonical_codec::field_frame`]`, and `[`canonical_codec::evm_abi`]`).
  > - **`Requirements:` tags (`packages/protocol-products/src/deployment_identity/mod.rs`):** version `IC-05@v2` to `IC-05@v3` and `LC-04` to `LC-04@v2` (updating inline `LC-04` citations in `mod.rs` prose to `LC-04@v2` to match); retain all unaffected requirement tags unchanged. Complete `Requirements:` list:
  >   - `IC-05@v3`
  >   - `IC-09@v2`
  >   - `FF-04`
  >   - `LC-04@v2`
  >   - `LC-10@v2`
  >   - `LI-01@v2`
  >   - `XA-01@v2`
  > - **Architectural surface specification (`packages/protocol-products/src/deployment_identity/mod.rs`):**
  >   - On the `PrincipalId` entry under `Typed views and owned Clone boundary product wrappers`, specify that `PrincipalId` derives `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash` so `PrincipalId` participates directly in `BTreeSet<PrincipalId>` / `BTreeMap<PrincipalId, _>` allowlists and totally ordered scope, capability, declaration, plan-parameter, and acceptance records, with derived `Ord` over private `(form_descriptor: PrincipalIdFormDescriptor, encoding: Vec<u8>)` ordering `PrincipalIdFormDescriptor::EvmBytes20` before `PrincipalIdFormDescriptor::ProtocolBytes64` and, within each form, ordering lexicographically by the fixed-width `1`-byte-versioned big-endian `EvmAbiCodec` principal bytes.
  > - **Branch contract update (`packages/protocol-products/src/deployment_identity/mod.rs`):** retain all existing branch tags unchanged and add `Branches (PrincipalId::cmp and PrincipalId::partial_cmp):` with branch tag `BRANCH-PRINCIPAL-ID-CANONICAL-ORDER`:
  >   - `BRANCH-PRINCIPAL-ID-CANONICAL-ORDER`:
  >     Condition: validated `PrincipalId` values across `PrincipalIdFormDescriptor::EvmBytes20` (`20`-byte `Base` principals) and `PrincipalIdFormDescriptor::ProtocolBytes64` (`64`-byte `Chain_PQ` principals) are compared via derived `PartialOrd` / `Ord` or collected into `BTreeSet<PrincipalId>` (including membership and `BTreeSet::is_subset` containment).
  >     Decision: derived lexicographic `Ord` over private `(form_descriptor, encoding)` orders `EvmBytes20` (`wire_code == 1_u8`) strictly before `ProtocolBytes64` (`wire_code == 2_u8`) and, within each form, compares canonical `1`-byte `DeploymentIdentityEncodingVersion::V1`-prefixed `EvmAbiCodec` frames whose fixed prefix and zero-padding make byte ordering identical to big-endian principal-byte ordering.
  >     Dependency: `PrincipalIdFormDescriptor::cmp` and `<[u8] as Ord>::cmp`.
  >     Outcome: `Ord::cmp` returns deterministic total `std::cmp::Ordering` (`PartialOrd::partial_cmp` returns `Some(Ordering)`), `EvmBytes20` principals sort strictly before `ProtocolBytes64` principals, same-form principals differing in principal bytes sort by big-endian byte order, and `BTreeSet<PrincipalId>` deduplicates equal principals and iterates in canonical ascending order independent of insertion order.
  >
  > #### Folder Update — `packages/protocol-products/src/intent_and_voucher_forms` (`protocol-products/intent_and_voucher_forms`)
  >
  > - **Module-documentation cross-references (`packages/protocol-products/src/intent_and_voucher_forms/mod.rs`):** unchanged (`[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`canonical_codec::field_frame`]`, `[`canonical_codec::evm_abi`]`, `[`crate::deployment_identity`]`, `[`crate::merkle_commitment`]`, and `[`crate::key_commitment`]`).
  > - **`Requirements:` tags (`packages/protocol-products/src/intent_and_voucher_forms/mod.rs`):** version `BS32` to `BS32@v2` (updating inline `BS32` citations in `mod.rs` prose to `BS32@v2` to match); retain all unaffected requirement tags unchanged. Complete `Requirements:` list:
  >   - `BS32@v2`
  >   - `LC-13@v2`
  >   - `PC-03@v2`
  >   - `X33@v2`
  >   - `XA-01@v2`
  > - **Architectural surface specification (`packages/protocol-products/src/intent_and_voucher_forms/mod.rs`):**
  >   - On the `Caip2ChainId` entry under `Validated CAIP-2 chain-identifier boundary parser/formatter`, specify that `Caip2ChainId` derives `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash` alongside `Display`, keeping private fields in declared order `namespace: Caip2ChainNamespace`, `chain_id: u64`, `reference: String`, and `caip2_text: String` so derived `Ord` orders canonically by `(namespace, chain_id)` (`Caip2ChainNamespace::Eip155` before `Caip2ChainNamespace::ChainPq`, then numeric ascending `u64` `chain_id` rather than ASCII-lexicographic decimal strings, with `reference` and `caip2_text` functionally determined by `(namespace, chain_id)`).
  > - **Branch contract update (`packages/protocol-products/src/intent_and_voucher_forms/mod.rs`):** retain all existing branch tags unchanged, extend the `Caip2ChainId` branch group heading to include `Caip2ChainId::cmp` and `Caip2ChainId::partial_cmp`, and add branch tag `BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER`:
  >   - `BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER`:
  >     Condition: validated `Caip2ChainId` values across `Caip2ChainNamespace::Eip155` and `Caip2ChainNamespace::ChainPq` and distinct `chain_id` values (including multi-digit numeric boundaries such as `2` versus `10`) are compared via derived `PartialOrd` / `Ord` or collected into `BTreeSet<Caip2ChainId>`.
  >     Decision: derived lexicographic `Ord` over private `(namespace, chain_id, reference, caip2_text)` compares `Caip2ChainNamespace` first (`Eip155` at `1_u8` strictly before `ChainPq` at `2_u8`) and `chain_id: u64` numerically second ahead of functionally determined `reference` and `caip2_text` so multi-digit chain IDs never invert under ASCII string order.
  >     Dependency: `Caip2ChainNamespace::cmp` and `u64::cmp`.
  >     Outcome: `Ord::cmp` returns deterministic total `std::cmp::Ordering` (`PartialOrd::partial_cmp` returns `Some(Ordering)`), `eip155:<chain_id>` identifiers sort strictly before `chainpq:<chain_id>` identifiers, same-namespace identifiers sort by ascending numeric `chain_id` (`eip155:2 < eip155:10`), and `BTreeSet<Caip2ChainId>` deduplicates equal identifiers and iterates in canonical ascending order independent of insertion order.
  >
  > Signed: Claude Opus 4.6 (`correction`)

- **Blocks:** `packages/chain-port/src/declaration` (`chain-port/declaration`) and downstream `chain-port` build units (`chain-port/acceptance`, `chain-port/error`, `chain-port/port`, `chain-port/call`, `chain-port/quorum_view`, `chain-port/port_substitute`)
- **Status:** `released`
- **Resolution:** Released by owner (`Approved.`); queued for `correction` (`applyCorrection`) and `revise` across `protocol-products/deployment_identity` and `protocol-products/intent_and_voucher_forms`.
