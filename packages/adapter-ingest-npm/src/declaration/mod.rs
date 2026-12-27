//! Static `IngestMemberDeclaration` and inner-selection bindings for `adapter-ingest-npm` over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`hashing_port::declaration`], [`signature_port::declaration`], [`package_host_port::declaration`], and [`ingest_port::declaration`].
//!
//! This pre-fold member-declaration folder assembles the static `IngestMemberDeclaration` for `IngestIdentifier::Npm` from validated `NpmIngestSettings` in [`crate::settings`], declaring `PackageNamespaceIdentifier::Npm`, `TarballMutabilityPosture::ImmutableBytesRequired`, `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (`0-RTT`-rejecting WebPKI TLS 1.3), Option C1 universal `CommitmentSchemeId::CtMerkle512_4kV1` under `PlaintextRootDisclosureMode::Public`, `DeploymentIdFormDescriptor::CanonicalBytes64`, `ParameterSetDigestFormDescriptor::CanonicalBytes64`, and `EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant` (`PC-02`).
//! It also fixes least-authority `None`-only single-use input slots (zero single-use or secret custody over [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::secret_wrapper`]), `IngestEffectPosture::ReadOnlyNonIrreversible` (`performs_irreversible_effect() == false`, `refusal_can_follow_irreversible_effect() == false`, admitting `ExecutionIdempotencyScopeKind::StageExecution` and `InnerFamilyCall` over [`boundary_wrappers::idempotency_primitives`] while refusing compensation and finalizer keys), `IngestCrashRepetition::SafeReadOnlyRepeatable`, and acyclic inner family selections `{IngestInnerSelection::Hashing, IngestInnerSelection::Signature}` bound to `HashingIdentifier::CtMerkle` and policy-scoped `SignatureIdentifier::{P256, P384}` on `SignatureLayerRole::UpstreamIngestAttestation` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types:
//! - Inner-family member-binding descriptor `NpmIngestInnerSelectionBindings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `hashing_member: HashingIdentifier` (`HashingIdentifier::CtMerkle` from [`hashing_port::declaration`]), `signature_members: BTreeSet<SignatureIdentifier>` (`{SignatureIdentifier::P256}` under `IngestAttestationSchemePolicy::EcdsaP256Only` or `{SignatureIdentifier::P256, SignatureIdentifier::P384}` under `IngestAttestationSchemePolicy::EcdsaP256OrP384` from [`signature_port::declaration`]), and `signature_layer_role: SignatureLayerRole` (`SignatureLayerRole::UpstreamIngestAttestation` from [`signature_port::declaration`]), confining inner cryptographic verification strictly to external upstream registry attestation curves (`LC08`, `S30`) and Option C1 plaintext tarball hashing (`FF-01`).
//!   - Exposes `const fn hashing_member(&self) -> HashingIdentifier`, `fn signature_members(&self) -> &BTreeSet<SignatureIdentifier>`, `const fn signature_layer_role(&self) -> SignatureLayerRole`, and `fn admits_signature_scheme(&self, scheme_id: SignatureSchemeId) -> bool` over `SignatureSchemeId` from [`protocol_products::key_commitment`].
//! - Standalone four-slot pre-fold declaration builder function:
//!   - `build_npm_ingest_member_declaration(deps: &NpmIngestDeclarationDeps, params: NpmIngestDeclarationParams, payload: NpmIngestDeclarationPayload) -> NpmIngestDeclarationReturn` (`NpmIngestDeclarationFn`, `Result<NpmIngestDeclarationSuccessReturn, NpmIngestDeclarationError>`).
//!   - `NpmIngestDeclarationDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero external IO or process handles because static member declaration assembly is pure and deterministic).
//!   - `NpmIngestDeclarationParams { pub settings: NpmIngestSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`, taking pre-fold validated operational settings from [`crate::settings`]).
//!   - `NpmIngestDeclarationPayload {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because static declaration assembly consumes no per-run payload).
//!   - `NpmIngestDeclarationSuccessReturn { pub member_declaration: IngestMemberDeclaration, pub inner_selections: NpmIngestInnerSelectionBindings }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//! - Static `IngestMemberDeclaration` invariants assembled by `build_npm_ingest_member_declaration` via `IngestMemberDeclaration::try_new` from [`ingest_port::declaration`]:
//!   - Identity and namespace: `identifier: IngestIdentifier::Npm`, `namespace: PackageNamespaceIdentifier::Npm` (from [`package_host_port::declaration`]).
//!   - Policy-scoped `LC08` / `S30` attestation scheme admission: `admitted_scheme_policies` equals `{EcdsaP256Only}` when `params.settings.attestation_scheme_policy() == EcdsaP256Only`, or `{EcdsaP256Only, EcdsaP256OrP384}` when `params.settings.attestation_scheme_policy() == EcdsaP256OrP384` (because a `P-256`-or-`P-384` configured adapter admits both stricter `P-256`-only and `P-256`/`P-384` stage plans while a `P-256`-only configured adapter refuses `P-384` plans at the fold).
//!   - Operational bounds from validated `params.settings`: `min_tarball_ceiling` at `MIN_UPSTREAM_TARBALL_CEILING_BYTES` (`1_024`), `max_tarball_ceiling` at `params.settings.tarball_ceiling()`, `min_deadline_millis` at `MIN_INGEST_DEADLINE_MILLIS` (`100`), `max_deadline_millis` at `params.settings.call_budget().deadline_millis()`, `max_retry_attempts` at `params.settings.call_budget().max_attempts()`, and `transient_retry_failures` covering `IngestTransientFailureKind::ALL` (`ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, `UpstreamGatewayUnavailable`) so `404` absence, oversized payloads, digest mismatches, and forged signatures never retry (`FF-01`).
//!   - Fixed protocol, Option C1, and escrow-authority invariants: `mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired`, `accepted_tls_profile_forms: {TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint}` (from [`protocol_products::key_commitment`]), `accepted_commitment_schemes: {CommitmentSchemeId::CtMerkle512_4kV1}` (from [`protocol_products::merkle_commitment`]), `accepted_deployment_id_forms: {DeploymentIdFormDescriptor::CanonicalBytes64}` and `accepted_parameter_set_forms: {ParameterSetDigestFormDescriptor::CanonicalBytes64}` (from [`protocol_products::deployment_identity`]), and `authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant` (`PC-02`).
//!   - Least-authority single-use, inheritance, cross-slot, inner-selection, and effect invariants:
//!     `declared_single_use_slot_forms` mapping every `IngestInputSlot::ALL` variant (`TarballFetchRequest`, `AttestationVerificationQuery`, `EscrowProvenanceBindingInput`) to `None` (zero `SingleUseFormDescriptor` custody over [`boundary_wrappers::single_use_wrapper`] and zero `SecretFormDescriptor` custody over [`boundary_wrappers::secret_wrapper`]), `output_inheritances` covering every `IngestOutputSlot` (`VerifiedUpstreamTarball` inheriting `SourceIdentifier`, `Namespace`, `TarballCeiling`, and `MutabilityPosture` from `TarballFetchRequest`; `ValidatedReleaseAttestation` inheriting `SourceIdentifier`, `Namespace`, `AttestationSchemePolicy`, and `CommitmentScheme` from `AttestationVerificationQuery`; `EscrowProvenanceRecord` inheriting `SourceIdentifier`, `Namespace`, `AttestationSchemePolicy`, `CommitmentScheme`, `DeploymentIdForm`, `ParameterSetForm`, and `AuthorityPosture` from `EscrowProvenanceBindingInput`).
//!     Also fixes `cross_slot_relations` to `IngestCrossSlotRelation::ALL`, `fixed_inner_selections` to `{IngestInnerSelection::Hashing, IngestInnerSelection::Signature}`, `effect_posture` to `IngestEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition` to `IngestCrashRepetition::SafeReadOnlyRepeatable`, and `can_raise_post_admission_refusal` to `true`.
//! - Secret-free uniquely owned thread-safe error `NpmIngestDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `IngestDeclaration(IngestDeclarationError)` surfacing any port-declaration construction error from [`ingest_port::declaration`] unchanged via `std::error::Error::source`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `NpmIngestDeclarationDeps`, `NpmIngestDeclarationParams`, `NpmIngestDeclarationPayload`, `NpmIngestInnerSelectionBindings`, and `NpmIngestDeclarationSuccessReturn`, plus standalone function mock `mock_build_npm_ingest_member_declaration` implementing `NpmIngestDeclarationFn`.
//!
//! Branches (`build_npm_ingest_member_declaration`):
//! - `BRANCH-DECLARATION-P256-ONLY-POLICY`: Condition: `params.settings.attestation_scheme_policy() == IngestAttestationSchemePolicy::EcdsaP256Only`.
//!   Decision: sets `admitted_scheme_policies` to `{IngestAttestationSchemePolicy::EcdsaP256Only}`, binds `inner_selections` to `HashingIdentifier::CtMerkle`, `{SignatureIdentifier::P256}`, and `SignatureLayerRole::UpstreamIngestAttestation`, constructs `min_tarball_ceiling` at `MIN_UPSTREAM_TARBALL_CEILING_BYTES`, populates `IngestMemberDeclarationConstructorParams` from `params.settings` and fixed `npm` invariants, and validates via `IngestMemberDeclaration::try_new` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `UpstreamTarballSizeCeiling::try_new` and `IngestMemberDeclaration::try_new` from [`ingest_port::declaration`].
//!   Outcome: returns `Ok(NpmIngestDeclarationSuccessReturn { member_declaration, inner_selections })`.
//! - `BRANCH-DECLARATION-P256-OR-P384-POLICY`: Condition: `params.settings.attestation_scheme_policy() == IngestAttestationSchemePolicy::EcdsaP256OrP384`.
//!   Decision: sets `admitted_scheme_policies` to `{IngestAttestationSchemePolicy::EcdsaP256Only, IngestAttestationSchemePolicy::EcdsaP256OrP384}`, binds `inner_selections` to `HashingIdentifier::CtMerkle`, `{SignatureIdentifier::P256, SignatureIdentifier::P384}`, and `SignatureLayerRole::UpstreamIngestAttestation`, constructs `min_tarball_ceiling` at `MIN_UPSTREAM_TARBALL_CEILING_BYTES`, populates `IngestMemberDeclarationConstructorParams` from `params.settings` and fixed `npm` invariants, and validates via `IngestMemberDeclaration::try_new` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `UpstreamTarballSizeCeiling::try_new` and `IngestMemberDeclaration::try_new` from [`ingest_port::declaration`].
//!   Outcome: returns `Ok(NpmIngestDeclarationSuccessReturn { member_declaration, inner_selections })`.
//! - `BRANCH-DECLARATION-PORT-REFUSAL-PROPAGATED`: Condition: `UpstreamTarballSizeCeiling::try_new` or `IngestMemberDeclaration::try_new` returns `Err(error)`.
//!   Decision: wraps the port-declaration refusal unchanged inside `NpmIngestDeclarationError::IngestDeclaration(error)` without panicking or discarding diagnostic context.
//!   Dependency: `UpstreamTarballSizeCeiling::try_new` and `IngestMemberDeclaration::try_new` from [`ingest_port::declaration`].
//!   Outcome: returns `Err(NpmIngestDeclarationError::IngestDeclaration(error))`.
//!
//! Branches (`NpmIngestInnerSelectionBindings` projections and `admits_signature_scheme`):
//! - `BRANCH-INNER-BINDINGS-PROJECTIONS`: Condition: `hashing_member`, `signature_members`, or `signature_layer_role` is queried on `NpmIngestInnerSelectionBindings`.
//!   Decision: returns the sealed `HashingIdentifier::CtMerkle`, `&BTreeSet<SignatureIdentifier>`, or `SignatureLayerRole::UpstreamIngestAttestation` (`FF-01`, `LC08`, `S30`).
//!   Dependency: none.
//!   Outcome: returns `HashingIdentifier`, `&BTreeSet<SignatureIdentifier>`, or `SignatureLayerRole`.
//! - `BRANCH-INNER-BINDINGS-ADMITS-SCHEME`: Condition: `admits_signature_scheme(scheme_id)` receives `SignatureSchemeId::EcdsaP256` (when `SignatureIdentifier::P256` is in `self.signature_members`) or `SignatureSchemeId::EcdsaP384` (when `SignatureIdentifier::P384` is in `self.signature_members`).
//!   Decision: exhaustive `match` on `scheme_id` checks membership of the corresponding `SignatureIdentifier` in `self.signature_members` (`LC08`, `S30`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `true`.
//! - `BRANCH-INNER-BINDINGS-REFUSES-DISALLOWED-SCHEME`: Condition: `admits_signature_scheme(scheme_id)` receives `SignatureSchemeId::EcdsaP384` under `P256`-only bindings, or any non-ingest protocol scheme (`MlDsa87`, `MlDsa65`, `CompositeMlDsa87EcdsaP384Sha512`, `CompositeMlDsa65EcdsaP384Sha512`, `Ed25519`, `Secp256k1`).
//!   Decision: exhaustive `match` excludes unbound or non-ingest curves fail-closed (`LC08`, `S30`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `false`.
//!
//! Branches (`NpmIngestDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: `NpmIngestDeclarationError::IngestDeclaration(inner)` is formatted via `std::fmt::Display`.
//!   Decision: delegates formatting to `inner` with zero raw secret bytes.
//!   Dependency: `IngestDeclarationError::fmt` from [`ingest_port::declaration`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `NpmIngestDeclarationError::IngestDeclaration(inner)` is queried via `std::error::Error::source`.
//!   Decision: surfaces the carried `IngestDeclarationError` reference unchanged.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
