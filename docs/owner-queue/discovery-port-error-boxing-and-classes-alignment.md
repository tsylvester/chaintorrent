# Proposed correction: box `DiscoveryError` private representation (`<= 128 B`), narrow `ReplayedFailure` to `ObservedSettlementOutcome`, and add `discovery-port/declaration` infallible constructors and `proptest` form generators

- **Kind:** proposed correction
- **Source:** `impl-discovery-admit_peers` (`implement` on `discovery-port/admit_peers` in `.agent/worktrees/impl-discovery-admit_peers`) and `corr-propose-discovery-port-error` (`correction` on the discovery report):

  > ### Discovery (`impl-discovery-admit_peers`)
  >
  > - **Discovery:** In the built folder `discovery-port/error` (`packages/discovery-port/src/error/interface.rs` and `packages/discovery-port/src/error/mod.rs`), `DiscoveryError` stores its private representation `DiscoveryErrorRepr` inline without `Box` indirection. Because `DiscoveryRefusalDetail::QueryObjectRootMismatch` and `DiscoveryRefusalDetail::CandidateObjectRootMismatch` each hold two `64`-byte `MerkleRoot` fields, `std::mem::size_of::<DiscoveryError>()` is `152` bytes, exceeding Clippy's `128`-byte `clippy::result_large_err` threshold. No function in `packages/discovery-port/src/error` returns `Result<_, DiscoveryError>`, so `clippy::result_large_err` did not fire when `discovery-port/error` was built. In `discovery-port/admit_peers`, `AdmitPeersReturn` is declared by module documentation as `Result<AdmitPeersSuccessReturn, DiscoveryError>`, causing `cargo clippy --manifest-path .agent/worktrees/impl-discovery-admit_peers/Cargo.toml -p discovery-port --all-targets --all-features -- -D warnings` to fail with `clippy::result_large_err` (`the Err-variant is at least 152 bytes`; `help: try reducing the size of error::interface::DiscoveryError, for example by boxing large elements`) at `packages/discovery-port/src/admit_peers/mod.rs:165:6`, `207:6`, `375:6`, `535:6`, and `packages/discovery-port/src/admit_peers/mock.rs:167:6`. Under `docs/agents/process/proof/linting-proof/declared-lint-scope.md`, adding `#[allow(clippy::result_large_err)]` in `admit_peers` is prohibited, and modifying `packages/discovery-port/src/error` crosses outside `packages/discovery-port/src/admit_peers`.
  > - **Impact:** Every synchronous folder in `discovery-port` and downstream adapters returning `Result<_, DiscoveryError>` (`discovery-port/admit_peers`, `discovery-port/aggregate`, `discovery-port/call`, `discovery-port/port_substitute`) depends on `DiscoveryError` having a `clippy::result_large_err`-clean stack size (`<= 128` bytes).
  >
  > ### Proposed Planning Update (`corr-propose-discovery-port-error`)
  >
  > #### 1. Planning-Document, Build-Manifest, and Package-Root Updates
  >
  > - **`docs/planning` and `docs/research`:** None required.
  > - **`packages/discovery-port/Cargo.toml` and `packages/discovery-port/src/lib.rs`:** None required (`tracing` and `proptest` gated behind `test-support` are already declared).
  > - **Coupled revision set:** **No** (no `Coupled:` line; `discovery-port/declaration` additions are strictly additive and revise first, followed by `discovery-port/error`, then `implement` on `admit_peers`, `aggregate`, `call`, and `port_substitute`).
  >
  > #### 2. Per-Folder Module-Documentation Updates
  >
  > ##### A. Built folder `discovery-port/declaration` (`packages/discovery-port/src/declaration/mod.rs`)
  >
  > - **Cross-references:** Unchanged (`[`boundary_wrappers::idempotency_primitives`]`, `[`protocol_products::deployment_identity`]`, `[`protocol_products::merkle_commitment`]`, `[`protocol_products::swarm_locators`]`).
  > - **`Requirements:` tags (versioned to `@v2`):** `SW-02@v2`, `BS16@v2`, `BS20@v2`.
  > - **Owned types and infallible constructors added alongside existing `try_new` surfaces (`docs/agents/standards/code/composition/classes.md`):**
  >   - `DeploymentScopedLocatorForm` (`DeploymentCiphertext`, `DeploymentSidecar`; `ALL` of `16` variants in ascending `Ord` order), exposing `const fn to_swarm_locator_form(self) -> SwarmLocatorForm`, `const fn to_discovery_query_form(self) -> DiscoveryLocatorQueryForm`, and total consuming narrowing `DeploymentScopedLocatorForm::narrow_swarm_locator_form(form: SwarmLocatorForm) -> SwarmLocatorFormNarrowing` (`RootOnly(SwarmLocatorForm)` or `DeploymentScoped(DeploymentScopedLocatorForm)`).
  >   - `DiscoveryPerSourceCandidateLimit` (`1..=256`, `MIN`, `MAX`, `get`, `try_new`, and infallible `const fn from_non_zero_u8(NonZeroU8PerSourceCandidateLimitParams)`).
  >   - `DiscoveryAggregatedCandidateLimit` (`1..=1_280`, `MIN`, `MAX`, `get`, `try_new`, and infallible `const fn from_per_source_limit(PerSourceAggregatedCandidateLimitParams)` and `const fn from_non_zero_u8(NonZeroU8AggregatedCandidateLimitParams)`).
  >   - `DiscoveryDeclaredMember` (`Local`, `Dht`, `Pex`, `Tracker`, `SeederMap(SeederMapInnerChainReadExpectation)`).
  >   - `SeederMapInnerChainReadExpectation::from_spec(SeederMapInnerChainReadExpectationSpecParams) -> Self`.
  >   - `DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams) -> Self`.
  >   - `DiscoveryStagePlanParams::from_spec(DiscoveryStagePlanSpecParams) -> Self` and `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams) -> Self`.
  >   - `DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams) -> Self`.
  >   - `DiscoveryMemberCandidateBatch::empty(EmptyDiscoveryMemberCandidateBatchParams) -> Self` and `DiscoveryMemberCandidateBatch::from_single_candidate(SingleDiscoveryMemberCandidateBatchParams) -> Self`.
  >   - `DiscoveryCandidatePeerSet::empty(EmptyDiscoveryCandidatePeerSetParams) -> Self`.
  > - **`#[cfg(any(test, feature = "test-support"))]` additions (`docs/agents/standards/testing/scopes/integration/contract-tests.md` and `product-form-generators.md`):**
  >   - Standard `<Type>Overrides` and `build_<type>` builders for all added owned structs and parameter structs.
  >   - Per-form multi-sample builders and deterministic seeded `proptest` strategies backed by persisted `FileFailurePersistence::SourceParallel("proptest-regressions")` conformance tests:
  >     - `build_discovery_locator_query_form_samples` and `arb_discovery_locator_query_for_form` across all `24` `DiscoveryLocatorQueryForm::ALL` variants;
  >     - `build_discovery_member_candidate_batch_form_samples` and `arb_discovery_member_candidate_batch_for_form` across all `60` `DiscoveryMemberOutputForm::ALL` variants;
  >     - `build_discovery_candidate_peer_set_form_samples` and `arb_discovery_candidate_peer_set_for_form` across all `8` `DiscoveryCandidatePeerSetForm::ALL` variants.
  > - **Branch contract updates:** Add `BRANCH-DEPLOYMENT-SCOPED-LOCATOR-FORM-BIJECTION-AND-NARROWING`, `BRANCH-CANDIDATE-LIMIT-TRY-NEW-OUT-OF-BOUNDS`, `BRANCH-CANDIDATE-LIMIT-VALID-AND-INFALLIBLE`, `BRANCH-SEEDER-MAP-CHAIN-READ-FROM-SPEC`, `BRANCH-DECLARATION-FROM-SPEC`, `BRANCH-STAGE-PLAN-FROM-SPEC-AND-SINGLE-SOURCE`, `BRANCH-BOUNDARY-VALUES-INFALLIBLE-CONSTRUCTORS`, and version `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > ##### B. Built folder `discovery-port/error` (`packages/discovery-port/src/error/mod.rs`)
  >
  > - **`Requirements:` tags (versioned to `@v2`):** `SW-02@v2`.
  > - **Owned types and representation updates:**
  >   - Box private `DiscoveryErrorRepr` inside `DiscoveryError` (`repr: Box<DiscoveryErrorRepr>`) so `size_of::<DiscoveryError>() == size_of::<usize>()` (`<= 128` bytes), eliminating `clippy::result_large_err` under `-D warnings` while keeping unique ownership (`!Clone`, `Send + Sync + 'static`, zero `Arc` or `Rc`) and preserving all existing constructors, accessors, `PartialEq`/`Eq`, `Display`, `Error::source`, and reference downcasting.
  >   - Narrow `DiscoveryRefusalDetail::ReplayedFailure` from `{ outcome: SettlementOutcomeEnvelope }` to `{ outcome: ObservedSettlementOutcome }` over `boundary_wrappers::idempotency_primitives` (`XA-03@v3`).
  >   - Add `ValidatedDiscoverySourceFailuresParams { pub primary: DiscoverySourceFailure, pub additional: Vec<DiscoverySourceFailure> }` (plus `ValidatedDiscoverySourceFailuresParamsOverrides` and `build_validated_discovery_source_failures_params` under `test-support`) and infallible `NonEmptyDiscoverySourceFailures::from_source_failures(params: ValidatedDiscoverySourceFailuresParams) -> Self`.
  > - **Branch contract updates:** Version `BRANCH-REFUSAL-DETAIL-KIND@v2`, `BRANCH-REFUSAL-DETAIL-INNER-SOURCE-ABSENT@v2`, `BRANCH-AUXILIARY-ERROR-DISPLAY-AND-SOURCE@v2`, `BRANCH-DISCOVERY-ERROR-FROM-MEMBER-SOURCE@v2`, `BRANCH-DISCOVERY-ERROR-FROM-REFUSAL-DETAIL@v2`, `BRANCH-DISCOVERY-ERROR-FROM-EXHAUSTED-SOURCES@v2`, `BRANCH-DISCOVERY-ERROR-OUTER-EQUALITY@v2`, and `BRANCH-DISCOVERY-ERROR-DISPLAY-AND-STD-SOURCE@v2`, and add `BRANCH-EXHAUSTED-SOURCES-FROM-SOURCE-FAILURES`.
  >
  > ##### C. Plan-only folder `discovery-port/call` (`packages/discovery-port/src/call/mod.rs`)
  >
  > - Update `BRANCH-CALL-SINGLE-MEMBER-PROPAGATE-ERROR` and `BRANCH-CALL-SINGLE-MEMBER-SUCCESS` to construct the narrowed `{selected_member}` stage plan infallibly via `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams { base_plan: params.stage_plan, selected_source: selected_member })` instead of calling fallible `DiscoveryStagePlanParams::try_new` inside production `call_discovery`.

- **Blocks:** `packages/discovery-port/src/declaration` (`discovery-port/declaration`), `packages/discovery-port/src/error` (`discovery-port/error`), `packages/discovery-port/src/admit_peers` (`discovery-port/admit_peers`), `packages/discovery-port/src/aggregate` (`discovery-port/aggregate`), `packages/discovery-port/src/call` (`discovery-port/call`), and `packages/discovery-port/src/port_substitute` (`discovery-port/port_substitute`)
- **Status:** `released`
- **Resolution:** owner accepted and released in-turn; awaiting `correction` application and validation.
