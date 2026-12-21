//! Concrete-independent package-host failure dispositions (`PackageHostDisposition`), fail-closed competing-root (`PR-02`) and pre-parse size-ceiling refusal details (`PackageHostRefusalDetail`), and thread-safe `PackageHostError` carrying opaque member sources and single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This family-error folder sits immediately above [`crate::declaration`] with zero process-boundary and zero concrete or adapter dependencies, owning the single error surface shared across `package-host-port` (`port`, `call`, and `port_substitute`), `adapter-package-host-npm`, `concrete-resolution-stage`, and `plan-orchestrator`.
//! It pairs concrete-independent failure dispositions with either a uniquely owned opaque member error source recoverable by reference via standard error-trait downcasting or a closed family-level refusal detail covering pre-parse request size breaches (`XA-01`), read-only least-authority boundary violations (`XA-02`), fail-closed client-evidence competing-root alias refusals (`PR-02`), and zero-metadata-store portable packument refusals (`PR-09`), while returning unconsumed `SingleUseWrapper` inputs by move on pre-effect refusals and rendering zero raw secret bytes in diagnostics (`XA-04`).
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-04@v2`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Concrete-independent failure dispositions and narrowed custody subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), deriving total order without hand-written `Ord` implementations and reserving `0_u8` so zeroed bytes never alias a valid disposition tag:
//!   - `PackageHostDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]` in strictly ascending `Ord` and `wire_code` order `1_u8..=4_u8`, total lowercase snake-case `const fn name(self) -> &'static str` returning `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, and `"ambiguous_in_flight_failure"`, `const fn wire_code(self) -> u8`, `const fn admits_single_use_recovery(self) -> bool`, and consuming partition `const fn into_narrowing(self) -> PackageHostDispositionNarrowing`).
//!   - `PreEffectPackageHostDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`, `const fn name(self) -> &'static str`, `const fn wire_code(self) -> u8` returning `1_u8` and `2_u8`, and total widening `const fn into_disposition(self) -> PackageHostDisposition`), typing pre-effect error constructors that admit unconsumed `SingleUseWrapper` recovery by move without runtime disposition checks.
//!   - `PostCustodyPackageHostDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; `ALL: [Self; 2]`, `const fn name(self) -> &'static str` returning `"settled_post_effect_failure"` and `"ambiguous_in_flight_failure"`, `const fn wire_code(self) -> u8` returning `3_u8` and `4_u8` matching widened `PackageHostDisposition::wire_code`, and total widening `const fn into_disposition(self) -> PackageHostDisposition`), typing post-custody member error constructors that carry zero unconsumed pre-effect single-use wrappers by construction.
//!   - `PackageHostDispositionNarrowing` (`PreEffect(PreEffectPackageHostDisposition)`, `PostCustody(PostCustodyPackageHostDisposition)`), partitioning `PackageHostDisposition` via one exhaustive `match` checking nothing again.
//! - Closed slot, least-authority violation, and packument-refusal identifiers (`Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), avoiding raw `&'static str` or `String` slot/reason labels inside refusal payloads:
//!   - `PackageHostSlot` (`Clone`, `Copy`; `Input(PackageHostInputSlot)`, `Output(PackageHostOutputSlot)` over `PackageHostInputSlot` and `PackageHostOutputSlot` from [`crate::declaration`]), exposing `ALL: [Self; 6]` in strictly ascending `Ord` order (`Input(LoopbackInboundRequest)`, `Input(AliasLookupQuery)`, `Input(PackumentSynthesisInput)`, `Output(LoopbackOutboundResponse)`, `Output(AliasResolutionRecord)`, `Output(AssembledPortablePackument)`) and `const fn name(self) -> &'static str` (`"input.loopback_inbound_request"`, `"input.alias_lookup_query"`, `"input.packument_synthesis_input"`, `"output.loopback_outbound_response"`, `"output.alias_resolution_record"`, `"output.assembled_portable_packument"`).
//!   - `PackageHostAuthorityViolation` (`Clone`, `Copy`; `WriteVerbOnReadOnlyEndpoint`, `SingleUseInputOnReadOnlySlot { slot: PackageHostInputSlot, single_use_form: SingleUseFormDescriptor }`, `SecretMaterialExposure { secret_form: SecretFormDescriptor }`, `NonExecutionIdempotencyScope { scope_kind: IdempotencyScopeKind }` over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`]), exposing `const fn kind_name(&self) -> &'static str` (`"write_verb_on_read_only_endpoint"`, `"single_use_input_on_read_only_slot"`, `"secret_material_exposure"`, `"non_execution_idempotency_scope"`) for `XA-02` least-authority diagnostics.
//!   - `PackumentSynthesisFailureReason` (`Clone`; `NoDecryptableVersions`, `DanglingDistTag { dist_tag: DistTagName, referenced_version: PackageVersion }`, `NonCanonicalTarballHost { expected_host: CanonicalRegistryHost }` over [`crate::declaration`]), exposing `const fn kind_name(&self) -> &'static str` (`"no_decryptable_versions"`, `"dangling_dist_tag"`, `"non_canonical_tarball_host"`) for `PR-09` zero-metadata-store packument and outage diagnostics.
//! - Closed family-level refusal details (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), carrying zero concrete or vendor error variants and zero raw secret bytes:
//!   - `PreEffectPackageHostRefusalDetail` enumerating the `13` pre-effect refusal variants over [`crate::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`]:
//!     - Family-call and custody-boundary refusals: `ReceiptFormRefusal { expected_slot: PackageHostSlot }`, `UnselectedIdentifier { identifier: PackageHostIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, and `Declaration(PackageHostDeclarationError)`.
//!     - Loopback, least-authority, alias, and packument refusals: `PreParseRequestSizeBounds { actual_bytes: usize, ceiling: PreParseRequestCeiling }`, `LeastAuthorityViolation { scope: PackageHostAuthorityScope, violation: PackageHostAuthorityViolation }`, `UnsupportedCommitmentOrDeploymentForm { namespace: PackageNamespaceIdentifier, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor }`, `CompetingAliasRoots { alias_key: PackageAliasKey, evidence_policy: AliasEvidencePolicy, competing_roots: CompetingAssetRoots }`, `UnregisteredPackageAlias { alias_key: PackageAliasKey }`, `VerifiedTarballRootMismatch { alias_key: PackageAliasKey, expected_root: CtMerkle512Root, deployment_id: DeploymentId }`, and `PackumentSynthesis { package_name: PackageName, upstream_availability: UpstreamRegistryAvailability, reason: PackumentSynthesisFailureReason }`.
//!     - Operations: `const fn detail_name(&self) -> &'static str`, `const fn pre_effect_disposition(&self) -> PreEffectPackageHostDisposition` (`PreEffectFailure` on `LiveLeaseConflict`; `ValueRefusal` on the remaining `12` variants), and total widening `fn into_refusal_detail(self) -> PackageHostRefusalDetail`.
//!   - `PackageHostRefusalDetail` enumerating all `14` family-level refusal details — those `13` pre-effect variants plus `ReplayedFailure { outcome: ObservedSettlementOutcome }` over `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`]:
//!     Exposes `const fn detail_name(&self) -> &'static str` (`"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, `"declaration"`, `"pre_parse_request_size_bounds"`, `"least_authority_violation"`, `"unsupported_commitment_or_deployment_form"`, `"competing_alias_roots"`, `"unregistered_package_alias"`, `"verified_tarball_root_mismatch"`, `"packument_synthesis"`), `const fn disposition(&self) -> PackageHostDisposition` (`SettledPostEffectFailure` on `ReplayedFailure`, `PreEffectFailure` on `LiveLeaseConflict`, and `ValueRefusal` on the other `12` variants), and consuming partition `fn into_narrowing(self) -> PackageHostRefusalDetailNarrowing`.
//!   - `PackageHostRefusalDetailNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`; `PreEffect(PreEffectPackageHostRefusalDetail)`, `ReplayedFailure(ObservedSettlementOutcome)`), partitioning `PackageHostRefusalDetail` via one exhaustive `match` checking nothing again.
//! - Owned and borrowed cause sums, infallible constructor-params types, decomposition record, and move-only thread-safe `PackageHostError`:
//!   - `PackageHostErrorCause` (`Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, omitting `Clone` and `Copy` with zero `Arc` or `Rc` handles) enumerating `MemberSource { member: PackageHostIdentifier, source: Box<dyn std::error::Error + Send + Sync + 'static> }` and `RefusalDetail(PackageHostRefusalDetail)` (implementing outer `PartialEq` and `Eq` by comparing `member == other_member` on `MemberSource` while ignoring the opaque `source`, and comparing `PackageHostRefusalDetail` equality on `RefusalDetail`), paired with borrowed `PackageHostErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`; `MemberSource { member: PackageHostIdentifier, source: &'a (dyn std::error::Error + Send + Sync + 'static) }`, `RefusalDetail(&'a PackageHostRefusalDetail)`).
//!   - Typed infallible constructor-params structs and closed sum (making post-custody or `ReplayedFailure` errors carrying unconsumed single-use inputs and mismatched refusal-detail dispositions unrepresentable without fallible `try_new` checks, while bounding `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` to `0..=3` entries in deterministic slot order by `PackageHostInputSlot` cardinality over [`boundary_wrappers::single_use_wrapper`]):
//!     - `PreEffectMemberErrorParams { pub member: PackageHostIdentifier, pub disposition: PreEffectPackageHostDisposition, pub source: Box<dyn std::error::Error + Send + Sync + 'static>, pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }`.
//!     - `PostCustodyMemberErrorParams { pub member: PackageHostIdentifier, pub disposition: PostCustodyPackageHostDisposition, pub source: Box<dyn std::error::Error + Send + Sync + 'static> }`.
//!     - `PreEffectRefusalErrorParams { pub detail: PreEffectPackageHostRefusalDetail, pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }`.
//!     - `ReplayedFailureErrorParams { pub outcome: ObservedSettlementOutcome }`.
//!     - `PackageHostErrorConstructorParams` (`PreEffectMember(PreEffectMemberErrorParams)`, `PostCustodyMember(PostCustodyMemberErrorParams)`, `PreEffectRefusal(PreEffectRefusalErrorParams)`, `ReplayedFailure(ReplayedFailureErrorParams)`).
//!   - Consuming decomposition record `PackageHostErrorParts { pub disposition: PackageHostDisposition, pub cause: PackageHostErrorCause, pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - `PackageHostError` (`!Clone`, `!Copy`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding uniquely owned boxed private storage `inner: Box<PackageHostErrorInner>` over private `PackageHostErrorInner { disposition: PackageHostDisposition, cause: PackageHostErrorCause, unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }`, `std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, zero `Arc`/`Rc` handles, zero raw secret bytes):
//!     Heap-allocating `PackageHostErrorInner` inside uniquely owned `Box<PackageHostErrorInner>` keeps `PackageHostError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, PackageHostError>` return across `package-host-port`, host package-host adapters, stage concretes, and `plan-orchestrator` satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<PackageHostError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing (`XA-04@v2`), while built-in `Box` place dereferencing (`&*self.inner` on shared borrows and `*self.inner` on consuming moves) preserves every `const fn` inspection signature (`disposition`, `member_identifier`, `refusal_detail`, `competing_roots`), by-value `SingleUseWrapper` move recovery, and drop-time `SingleUseWrapper` scrubbing.
//!     - Infallible constructors: `from_pre_effect_member(params: PreEffectMemberErrorParams) -> Self`, `from_post_custody_member(params: PostCustodyMemberErrorParams) -> Self`, `from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self`, `from_replayed_failure(params: ReplayedFailureErrorParams) -> Self`, and `new(params: PackageHostErrorConstructorParams) -> Self`.
//!     - Non-consuming inspection and typed reference recovery: `const fn disposition(&self) -> PackageHostDisposition`, `fn cause(&self) -> PackageHostErrorCauseRef<'_>`, `const fn member_identifier(&self) -> Option<PackageHostIdentifier>`, `const fn refusal_detail(&self) -> Option<&PackageHostRefusalDetail>`, `const fn competing_roots(&self) -> Option<&CompetingAssetRoots>`, `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `fn has_unconsumed_single_use_inputs(&self) -> bool`, `fn unconsumed_single_use_forms(&self) -> BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>`, and `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` (returning `Some` on `MemberSource` and `RefusalDetail(Declaration(_))` and `None` on other data refusal details via trait upcasting with zero `as` casts).
//!     - Consuming single-use move recovery: `fn into_unconsumed_single_use_inputs(self) -> BTreeMap<PackageHostInputSlot, SingleUseWrapper>` and `fn into_parts(self) -> PackageHostErrorParts`.
//!     - Secret-free `Debug` and `Display` rendering only `(slot.name(), wrapper.form_descriptor())` metadata for carried `SingleUseWrapper`s and deterministic ascending `CtMerkle512Root` lowercase hex digests on `CompetingAliasRoots`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` (gated to test configurations because `SingleUseWrapper` implements constant-time descriptor-and-content equality solely under test configurations so production builds expose no unkeyed secret-content equality oracle).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Sample member error `SamplePackageHostMemberError { pub label: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SamplePackageHostMemberErrorOverrides` and `build_sample_package_host_member_error`.
//!   - Builders for every owned struct and `PackageHostError` arm (with zero enum builders on closed sets or sum enums): `PreEffectMemberErrorParamsOverrides`, `build_pre_effect_member_error_params`, `build_pre_effect_member_package_host_error`, `PostCustodyMemberErrorParamsOverrides`, `build_post_custody_member_error_params`, `build_post_custody_member_package_host_error`, `PreEffectRefusalErrorParamsOverrides`, `build_pre_effect_refusal_error_params`, `build_package_host_error`, `ReplayedFailureErrorParamsOverrides`, `build_replayed_failure_error_params`, `build_replayed_failure_package_host_error`, `PackageHostErrorPartsOverrides`, and `build_package_host_error_parts`.
//!
//! Branches (`PackageHostDisposition`, `PreEffectPackageHostDisposition`, `PostCustodyPackageHostDisposition`, `PackageHostDispositionNarrowing`, `PackageHostSlot`, `PackageHostAuthorityViolation`, and `PackumentSynthesisFailureReason` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `PackageHostDisposition::ALL`, `PreEffectPackageHostDisposition::ALL`, `PostCustodyPackageHostDisposition::ALL`, and `PackageHostSlot::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and values of `PackageHostDispositionNarrowing`, `PackageHostAuthorityViolation`, and `PackumentSynthesisFailureReason` are compared across distinct variants and carried field values.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=4_u8` on `PackageHostDisposition`, `1_u8..=2_u8` on `PreEffectPackageHostDisposition`, and `3_u8..=4_u8` on `PostCustodyPackageHostDisposition`), orders `PackageHostSlot::Input` ahead of `PackageHostSlot::Output` matching `PackageHostSlot::ALL`, and orders parameterized `PackageHostDispositionNarrowing`, `PackageHostAuthorityViolation`, and `PackumentSynthesisFailureReason` deterministically by variant declaration order then carried fields.
//!   Dependency: `Ord::cmp`, `PackageHostDisposition::wire_code`, `PreEffectPackageHostDisposition::wire_code`, and `PostCustodyPackageHostDisposition::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values and deterministic closed-set ordering.
//!
//! Branches (`PackageHostDisposition`, `PreEffectPackageHostDisposition`, and `PostCustodyPackageHostDisposition` canonical spellings, wire codes, single-use recovery predicate, widening, and narrowing):
//! - `BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE`:
//!   Condition: `name(self)` or `wire_code(self)` is called on any `PackageHostDisposition`, `PreEffectPackageHostDisposition`, or `PostCustodyPackageHostDisposition` variant.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`) and nonzero `u8` wire code (`1_u8..=4_u8` on `PackageHostDisposition`, `1_u8..=2_u8` on `PreEffectPackageHostDisposition`, and `3_u8..=4_u8` on `PostCustodyPackageHostDisposition`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY`:
//!   Condition: `PackageHostDisposition::admits_single_use_recovery(self)` is called on `ValueRefusal` or `PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect dispositions as eligible to return unconsumed `SingleUseWrapper` inputs by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`:
//!   Condition: `PackageHostDisposition::admits_single_use_recovery(self)` is called on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-custody and settled dispositions as carrying zero unconsumed pre-effect `SingleUseWrapper` inputs.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-DISPOSITION-WIDEN-AND-NARROW`:
//!   Condition: `PreEffectPackageHostDisposition::into_disposition(self)`, `PostCustodyPackageHostDisposition::into_disposition(self)`, or `PackageHostDisposition::into_narrowing(self)` is called.
//!   Decision: exhaustive `match` widens narrowed subsets into `PackageHostDisposition` and partitions `PackageHostDisposition` into `PackageHostDispositionNarrowing::PreEffect` (`ValueRefusal`, `PreEffectFailure`) or `PackageHostDispositionNarrowing::PostCustody` (`SettledPostEffect`, `AmbiguousInFlight`) checking nothing again.
//!   Dependency: none.
//!   Outcome: returns the corresponding `PackageHostDisposition` or `PackageHostDispositionNarrowing` variant losslessly.
//!
//! Branches (`PackageHostSlot::name`, `PackageHostAuthorityViolation::kind_name`, and `PackumentSynthesisFailureReason::kind_name`):
//! - `BRANCH-SLOT-SPELLING`:
//!   Condition: `PackageHostSlot::name(self)` is called on `PackageHostSlot::Input(slot)` or `PackageHostSlot::Output(slot)`.
//!   Decision: exhaustive `match` maps each `Input` and `Output` slot variant to its distinct canonical prefixed snake-case `&'static str` spelling across all six `PackageHostSlot::ALL` members.
//!   Dependency: none.
//!   Outcome: returns the slot's distinct canonical `&'static str` spelling.
//! - `BRANCH-AUTHORITY-VIOLATION-KIND-SPELLING`:
//!   Condition: `PackageHostAuthorityViolation::kind_name(&self)` is called on `WriteVerbOnReadOnlyEndpoint`, `SingleUseInputOnReadOnlySlot`, `SecretMaterialExposure`, or `NonExecutionIdempotencyScope`.
//!   Decision: exhaustive `match` maps each `XA-02` least-authority violation variant to its distinct canonical snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the violation kind's canonical `&'static str` spelling.
//! - `BRANCH-PACKUMENT-FAILURE-REASON-KIND-SPELLING`:
//!   Condition: `PackumentSynthesisFailureReason::kind_name(&self)` is called on `NoDecryptableVersions`, `DanglingDistTag`, or `NonCanonicalTarballHost`.
//!   Decision: exhaustive `match` maps each `PR-09` packument-synthesis refusal reason to its distinct canonical snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the packument refusal reason's canonical `&'static str` spelling.
//!
//! Branches (`PreEffectPackageHostRefusalDetail` and `PackageHostRefusalDetail` canonical detail names, disposition mapping, widening, and narrowing):
//! - `BRANCH-REFUSAL-DETAIL-NAME`:
//!   Condition: `PreEffectPackageHostRefusalDetail::detail_name(&self)` or `PackageHostRefusalDetail::detail_name(&self)` is called on any refusal-detail variant.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` outcome-detail spelling without reading `Debug` or `Display` text.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` detail name.
//! - `BRANCH-REFUSAL-DETAIL-VALUE-REFUSAL-DISPOSITION`:
//!   Condition: `PreEffectPackageHostRefusalDetail::pre_effect_disposition(&self)` or `PackageHostRefusalDetail::disposition(&self)` is called on `ReceiptFormRefusal`, `UnselectedIdentifier`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `Declaration`, `PreParseRequestSizeBounds`, `LeastAuthorityViolation`, `UnsupportedCommitmentOrDeploymentForm`, `CompetingAliasRoots`, `UnregisteredPackageAlias`, `VerifiedTarballRootMismatch`, or `PackumentSynthesis`.
//!   Decision: exhaustive `match` classifies payload, form, pre-parse ceiling (`XA-01`), least-authority (`XA-02`), competing-root (`PR-02`), and packument-portability (`PR-09`) refusals that perform zero irreversible effect as `ValueRefusal`.
//!   Dependency: none.
//!   Outcome: returns `PreEffectPackageHostDisposition::ValueRefusal` or `PackageHostDisposition::ValueRefusal`.
//! - `BRANCH-REFUSAL-DETAIL-LIVE-LEASE-PRE-EFFECT-DISPOSITION`:
//!   Condition: `PreEffectPackageHostRefusalDetail::pre_effect_disposition(&self)` or `PackageHostRefusalDetail::disposition(&self)` is called on `LiveLeaseConflict`.
//!   Decision: exhaustive `match` classifies pre-custody live-lease contention before any irreversible effect enters custody as `PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `PreEffectPackageHostDisposition::PreEffectFailure` or `PackageHostDisposition::PreEffectFailure`.
//! - `BRANCH-REFUSAL-DETAIL-REPLAYED-SETTLED-DISPOSITION`:
//!   Condition: `PackageHostRefusalDetail::disposition(&self)` is called on `ReplayedFailure { .. }`.
//!   Decision: exhaustive `match` classifies replayed settled outcome records from `ObservedSettlementOutcome` as `SettledPostEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `PackageHostDisposition::SettledPostEffectFailure`.
//! - `BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW`:
//!   Condition: `PreEffectPackageHostRefusalDetail::into_refusal_detail(self)` or `PackageHostRefusalDetail::into_narrowing(self)` is called.
//!   Decision: exhaustive `match` widens each of the `13` pre-effect variants into `PackageHostRefusalDetail` and partitions `PackageHostRefusalDetail` into `PackageHostRefusalDetailNarrowing::PreEffect(PreEffectPackageHostRefusalDetail)` or `PackageHostRefusalDetailNarrowing::ReplayedFailure(ObservedSettlementOutcome)` checking nothing again.
//!   Dependency: none.
//!   Outcome: returns the corresponding `PackageHostRefusalDetail` or `PackageHostRefusalDetailNarrowing` variant losslessly.
//!
//! Branches (`PackageHostError::from_pre_effect_member`, `PackageHostError::from_post_custody_member`, `PackageHostError::from_pre_effect_refusal`, `PackageHostError::from_replayed_failure`, and `PackageHostError::new`):
//! - `BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER@v2`:
//!   Condition: `PackageHostError::from_pre_effect_member(params)` or `PackageHostError::new(PackageHostErrorConstructorParams::PreEffectMember(params))` is called with `PreEffectMemberErrorParams`.
//!   Decision: widens `params.disposition` via `PreEffectPackageHostDisposition::into_disposition` and boxes `(params.disposition.into_disposition(), PackageHostErrorCause::MemberSource { member: params.member, source: params.source }, params.unconsumed_single_use_inputs)` inside uniquely owned `Box<PackageHostErrorInner>`.
//!   Dependency: `PreEffectPackageHostDisposition::into_disposition`.
//!   Outcome: returns pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()` strictly below Clippy's `128`-byte `result_large_err` threshold) holding `ValueRefusal` or `PreEffectFailure`, the uniquely owned opaque member source for `params.member`, and all moved `SingleUseWrapper` inputs inside `Box<PackageHostErrorInner>`.
//! - `BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER@v2`:
//!   Condition: `PackageHostError::from_post_custody_member(params)` or `PackageHostError::new(PackageHostErrorConstructorParams::PostCustodyMember(params))` is called with `PostCustodyMemberErrorParams`.
//!   Decision: widens `params.disposition` via `PostCustodyPackageHostDisposition::into_disposition` and boxes `(params.disposition.into_disposition(), PackageHostErrorCause::MemberSource { member: params.member, source: params.source }, BTreeMap::new())` inside uniquely owned `Box<PackageHostErrorInner>`.
//!   Dependency: `PostCustodyPackageHostDisposition::into_disposition`.
//!   Outcome: returns pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`) holding `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, the uniquely owned opaque member source for `params.member`, and zero single-use wrappers inside `Box<PackageHostErrorInner>`.
//! - `BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL@v2`:
//!   Condition: `PackageHostError::from_pre_effect_refusal(params)` or `PackageHostError::new(PackageHostErrorConstructorParams::PreEffectRefusal(params))` is called with `PreEffectRefusalErrorParams`.
//!   Decision: computes `disposition` from `params.detail.pre_effect_disposition().into_disposition()`, widens `params.detail` via `PreEffectPackageHostRefusalDetail::into_refusal_detail`, and boxes `(disposition, PackageHostErrorCause::RefusalDetail(params.detail.into_refusal_detail()), params.unconsumed_single_use_inputs)` inside uniquely owned `Box<PackageHostErrorInner>`.
//!   Dependency: `PreEffectPackageHostRefusalDetail::pre_effect_disposition`, `PreEffectPackageHostDisposition::into_disposition`, and `PreEffectPackageHostRefusalDetail::into_refusal_detail`.
//!   Outcome: returns pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`) pairing the refusal detail's exact pre-effect disposition with `PackageHostRefusalDetail` and all moved `SingleUseWrapper` inputs inside `Box<PackageHostErrorInner>`.
//! - `BRANCH-CONSTRUCT-REPLAYED-FAILURE@v2`:
//!   Condition: `PackageHostError::from_replayed_failure(params)` or `PackageHostError::new(PackageHostErrorConstructorParams::ReplayedFailure(params))` is called with `ReplayedFailureErrorParams { outcome }`.
//!   Decision: boxes `(PackageHostDisposition::SettledPostEffectFailure, PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::ReplayedFailure { outcome }), BTreeMap::new())` inside uniquely owned `Box<PackageHostErrorInner>`.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`) holding `SettledPostEffectFailure`, `ReplayedFailure { outcome }`, and zero single-use wrappers inside `Box<PackageHostErrorInner>`.
//!
//! Branches (`PackageHostError::disposition`, `PackageHostError::cause`, `PackageHostError::member_identifier`, `PackageHostError::refusal_detail`, `PackageHostError::competing_roots`, `PackageHostError::downcast_member_source`, and `std::error::Error::source`):
//! - `BRANCH-INSPECT-CAUSE-MEMBER-SOURCE`:
//!   Condition: `disposition`, `cause`, `member_identifier`, `refusal_detail`, or `competing_roots` is called on a `PackageHostError` whose cause is `PackageHostErrorCause::MemberSource { member, source }`.
//!   Decision: exhaustive `match` over `&*self.inner` returns `self.inner.disposition`, `PackageHostErrorCauseRef::MemberSource { member, source: source.as_ref() }`, `Some(member)` from `member_identifier`, and `None` from `refusal_detail` and `competing_roots`.
//!   Dependency: none.
//!   Outcome: exposes the member identifier and borrowed opaque error trait object without leaking concrete types or cloning.
//! - `BRANCH-INSPECT-CAUSE-COMPETING-ROOTS-REFUSAL`:
//!   Condition: `disposition`, `cause`, `member_identifier`, `refusal_detail`, or `competing_roots` is called on a `PackageHostError` whose cause is `PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::CompetingAliasRoots { competing_roots, .. })`.
//!   Decision: exhaustive `match` returns `PackageHostDisposition::ValueRefusal`, `PackageHostErrorCauseRef::RefusalDetail(detail)`, `None` from `member_identifier`, `Some(detail)` from `refusal_detail`, and `Some(competing_roots)` from `competing_roots`.
//!   Dependency: none.
//!   Outcome: exposes the fail-closed `PR-02` refusal detail and deterministic ordered `&CompetingAssetRoots` of competing roots.
//! - `BRANCH-INSPECT-CAUSE-NON-COMPETING-REFUSAL`:
//!   Condition: `cause`, `member_identifier`, `refusal_detail`, or `competing_roots` is called on a `PackageHostError` holding any `PackageHostRefusalDetail` variant other than `CompetingAliasRoots`.
//!   Decision: exhaustive `match` returns `PackageHostErrorCauseRef::RefusalDetail(detail)`, `None` from `member_identifier`, `Some(detail)` from `refusal_detail`, and `None` from `competing_roots`.
//!   Dependency: none.
//!   Outcome: exposes the family-level `PackageHostRefusalDetail` borrow with absent member identifier and absent competing-root set.
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH`:
//!   Condition: `PackageHostError::downcast_member_source::<E>(&self)` is called when `self.inner.cause` (via `&*self.inner`) is `MemberSource { source, .. }` and `source` wraps a member error of exact type `E`.
//!   Decision: delegates to `source.downcast_ref::<E>()` without `as` casts.
//!   Dependency: `<dyn std::error::Error + Send + Sync>::downcast_ref`.
//!   Outcome: returns `Some(&E)` borrowing the intact member error.
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL`:
//!   Condition: `PackageHostError::downcast_member_source::<E>(&self)` is called when `self.inner.cause` (via `&*self.inner`) is `RefusalDetail(_)` or when `MemberSource` holds an error type distinct from `E`.
//!   Decision: returns `None` directly on `RefusalDetail` and delegates to `source.downcast_ref::<E>()` returning `None` on type mismatch.
//!   Dependency: `<dyn std::error::Error + Send + Sync>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-TRAIT-SOURCE-MEMBER`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.inner.cause` (via `&*self.inner`) is `MemberSource { source, .. }`.
//!   Decision: borrows the inner trait object via trait upcasting coercion to `&(dyn std::error::Error + 'static)` with zero `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` pointing to the intact member error.
//! - `BRANCH-ERROR-TRAIT-SOURCE-DECLARATION`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.inner.cause` (via `&*self.inner`) is `RefusalDetail(PackageHostRefusalDetail::Declaration(declaration_error))`.
//!   Decision: borrows `declaration_error` as the underlying `std::error::Error` source without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(declaration_error)` preserving `PackageHostDeclarationError` and its inner source chain.
//! - `BRANCH-ERROR-TRAIT-SOURCE-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.inner.cause` (via `&*self.inner`) is `RefusalDetail` holding any variant other than `Declaration`.
//!   Decision: exhaustive `match` identifies that family-level data refusal details carry no nested `std::error::Error` object.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PackageHostError::has_unconsumed_single_use_inputs`, `PackageHostError::unconsumed_single_use_forms`, `PackageHostError::into_unconsumed_single_use_inputs`, and `PackageHostError::into_parts`):
//! - `BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS@v2`:
//!   Condition: `has_unconsumed_single_use_inputs(&self)` or `unconsumed_single_use_forms(&self)` is called on `&PackageHostError`.
//!   Decision: borrows `unconsumed_single_use_inputs` through `&*self.inner`, checking `!self.inner.unconsumed_single_use_inputs.is_empty()` and projecting each `(slot, wrapper)` entry in deterministic `BTreeMap` slot order to `(*slot, wrapper.form_descriptor())` without reading or copying private payload bytes.
//!   Dependency: `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns `bool` or the slot-ordered `BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>`.
//! - `BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS@v2`:
//!   Condition: `into_unconsumed_single_use_inputs(self)` or `into_parts(self)` is called by value on `PackageHostError`.
//!   Decision: consumes `self` and unboxes `*self.inner` by value so carried `SingleUseWrapper`s in `unconsumed_single_use_inputs` (alongside `disposition` and `cause` inside `PackageHostErrorParts` on `into_parts`) move out intact without cloning or dropping, while dropping an unrecovered `PackageHostError` drops `Box<PackageHostErrorInner>` and scrubs carried `SingleUseWrapper` bytes in place.
//!   Dependency: none.
//!   Outcome: returns the moved `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` or `PackageHostErrorParts` with every carried `SingleUseWrapper` intact, or scrubs carried `SingleUseWrapper` bytes in place when dropped unrecovered.
//!
//! Branches (`std::fmt::Debug` and `std::fmt::Display` on `PreEffectPackageHostRefusalDetail`, `PackageHostRefusalDetail`, `PackageHostErrorCause`, `PackageHostErrorParts`, and `PackageHostError`):
//! - `BRANCH-DISPLAY-AND-DEBUG-MEMBER-SOURCE-SECRET-FREE`:
//!   Condition: `PackageHostError`, `PackageHostErrorCause`, or `PackageHostErrorParts` holding `MemberSource` (with or without secret-backed `SingleUseWrapper` entries in `unconsumed_single_use_inputs`) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: formats `"package_host"`, `disposition.name()`, `member.name()`, the member error's `Display` or `Debug` output, and each unconsumed single-use entry solely through `(slot.name(), wrapper.form_descriptor())`, rendering only closed form descriptors and never exposing raw secret bytes or suggesting insecure bypasses (`XA-04`).
//!   Dependency: `PackageHostDisposition::name`, `PackageHostIdentifier::name`, `PackageHostInputSlot::name`, `SingleUseWrapper::form_descriptor`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output identifying the failed capability, disposition, and member identifier and returns `std::fmt::Result`.
//! - `BRANCH-DISPLAY-AND-DEBUG-REFUSAL-DETAIL-SECRET-FREE`:
//!   Condition: `PreEffectPackageHostRefusalDetail`, `PackageHostRefusalDetail`, `PackageHostErrorCause`, `PackageHostErrorParts`, or `PackageHostError` holding `RefusalDetail` (including `CompetingAliasRoots`, `PreParseRequestSizeBounds`, `LeastAuthorityViolation`, and `PackumentSynthesis`, with or without secret-backed `SingleUseWrapper` entries) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: formats canonical `disposition.name()`, `detail.detail_name()`, non-secret structured refusal context (formatting every root in `competing_roots.roots()` as deterministic lowercase hex in ascending `BTreeSet<CtMerkle512Root>` order on `CompetingAliasRoots`, `PR-02`), and form-descriptor-only `(slot.name(), wrapper.form_descriptor())` summaries for any unconsumed single-use inputs.
//!   Dependency: `PackageHostDisposition::name`, `PackageHostRefusalDetail::detail_name`, `CompetingAssetRoots::roots`, `CtMerkle512Root::as_bytes`, `SingleUseWrapper::form_descriptor`, and `std::fmt::Formatter`.
//!   Outcome: writes deterministic, secret-free diagnostic output naming competing roots on `PR-02` refusals without exposing raw secret bytes or suggesting insecure bypasses and returns `std::fmt::Result`.
//!
//! Branches (`PartialEq::eq` on `PackageHostErrorCause`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq` on `PackageHostError` and `PackageHostErrorParts`):
//! - `BRANCH-OUTER-EQUALITY-CAUSE-AND-TEST-WRAPPER-EQUALITY`:
//!   Condition: two `PackageHostErrorCause` values are compared via `PartialEq::eq`, or under `#[cfg(any(test, feature = "test-support"))]` two `PackageHostError` or `PackageHostErrorParts` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition` equality, compares `PackageHostErrorCause` by matching `MemberSource` on `member == other_member` while ignoring opaque `Box<dyn std::error::Error + Send + Sync + 'static>` sources and matching `RefusalDetail` on full `PackageHostRefusalDetail` equality (`MemberSource != RefusalDetail`), and under `#[cfg(any(test, feature = "test-support"))]` compares `unconsumed_single_use_inputs` via `BTreeMap` equality delegating to `SingleUseWrapper`'s constant-time equality over form descriptor and content.
//!   Dependency: `PartialEq::eq` on `PackageHostDisposition`, `PackageHostIdentifier`, `PackageHostRefusalDetail`, and (`#[cfg(any(test, feature = "test-support"))]`) `SingleUseWrapper`.
//!   Outcome: returns `true` when all non-opaque outer error fields and test-configuration single-use inputs match and `false` on any disposition, member, refusal-detail, or single-use input difference.

mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod package_host_error;
mod refusal;
#[cfg(test)]
mod test_constructors_and_inspection;
#[cfg(test)]
mod test_dispositions_and_slots;
#[cfg(test)]
mod test_downcast_and_error_source;
#[cfg(test)]
mod test_recovery_fmt_and_equality;
#[cfg(test)]
mod test_refusal_details;
#[cfg(test)]
mod test_refusal_fmt;

#[cfg(any(test, feature = "test-support"))]
pub use interface::SamplePackageHostMemberError;
pub use interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostDispositionNarrowing,
    PackageHostError, PackageHostErrorCause, PackageHostErrorCauseRef,
    PackageHostErrorConstructorParams, PackageHostErrorParts, PackageHostRefusalDetail,
    PackageHostRefusalDetailNarrowing, PackageHostSlot, PackumentSynthesisFailureReason,
    PostCustodyMemberErrorParams, PostCustodyPackageHostDisposition, PreEffectMemberErrorParams,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PackageHostErrorPartsOverrides, PostCustodyMemberErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SamplePackageHostMemberErrorOverrides,
    build_package_host_error, build_package_host_error_parts,
    build_post_custody_member_error_params, build_post_custody_member_package_host_error,
    build_pre_effect_member_error_params, build_pre_effect_member_package_host_error,
    build_pre_effect_refusal_error_params, build_replayed_failure_error_params,
    build_replayed_failure_package_host_error, build_sample_package_host_member_error,
};
