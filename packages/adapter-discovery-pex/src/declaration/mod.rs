//! Static `DiscoveryDeclaration` producer (`DiscoveryIdentifier::Pex`, `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::None`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`discovery_port::declaration`].
//!
//! This folder owns the pre-fold static member declaration for the peer-exchange (PEX) discovery adapter: deriving a validated `DiscoveryDeclaration` strictly from admitted `PexDiscoverySettings` ([`crate::settings`]) and static protocol constants with zero network, socket, clock, transport-engine, or sibling adapter handles.
//! Separating static PEX declaration production from `adapter-discovery-pex/adapter` allows the composition root to collect declarations and execute the pre-fold DAG fold ahead of constructing live PEX runtime handles, while guaranteeing that the per-query candidate ceiling declared to the fold matches the admitted settings value verbatim.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface and owned types:
//! - Static PEX member-declaration constants over [`discovery_port::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]:
//!   - `PEX_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::Pex` (mapping bijectively to `DiscoverySourceId::Pex` from [`protocol_products::swarm_locators`]).
//!   - `PEX_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered` (emitting raw wire-observed BEP-11 peer-exchange endpoints as untrusted `ObservedUnfiltered` candidates so `discovery-port` peer admission applies bogon and reachability filtering without aborting batch decodes on unroutable peer advertisements).
//!   - `PEX_EFFECT_POSTURE: DiscoveryEffectPosture = DiscoveryEffectPosture::ReadOnlyNonIrreversible` (peer-exchange observation performs zero irreversible side effects and requires zero durable single-use custody).
//!   - `PEX_CRASH_REPETITION: DiscoveryCrashRepetition = DiscoveryCrashRepetition::SafeIdempotentRetry` (read-only PEX queries retry safely under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `PEX_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm` (`DiscoveryLocatorQueryForm::RootOnly { locator_kind: SwarmLocatorKind::BitTorrentV1, scheme_id: CommitmentSchemeId::CtMerkle512_4kV1, codec_kind: SwarmCodecKind::FieldFrame }`, anchoring the non-empty accepted query-form set).
//!   - `PEX_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 12]` holding all `12` `SwarmLocatorKind::BitTorrentV1` variants of `DiscoveryLocatorQueryForm` in strictly ascending `Ord` order across all three scopes (`RootOnly`, `DeploymentCiphertext` binding `DeploymentIdFormDescriptor::CanonicalBytes64`, and `DeploymentSidecar` binding `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64`), both `CommitmentSchemeId` variants (`CtMerkle512_4kV1`, `Blake3Bao1k`), and both `SwarmCodecKind` variants (`FieldFrame`, `EvmAbi`).
//!     BEP-11 peer exchange (`ut_pex`) addresses swarms exclusively by `20`-byte SHA-1 BitTorrent v1 infohash (`SwarmLocatorKind::BitTorrentV1`), whereas `SwarmLocatorKind::MerkleStreamNative` is reserved for native Merkle-streaming transport with no BEP-11 swarm key, so excluding `SwarmLocatorKind::MerkleStreamNative` from `PEX_ACCEPTED_QUERY_FORMS` refuses native-stream queries at the pre-fold DAG fold rather than failing at runtime.
//!   - `PEX_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame` and `PEX_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL` (`FieldFrame` and `EvmAbi`, supporting both canonical wire encodings on emitted `CandidatePeerProduct` batches).
//! - Standalone four-slot declaration-producer function surface:
//!   - `PexDiscoveryDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless struct; pure pre-fold static declaration construction invokes zero injected ports.
//!   - `PexDiscoveryDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless struct; all PEX identity, query-form, policy, codec, and posture declarations are fixed static constants.
//!   - `PexDiscoveryDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub settings: PexDiscoverySettings }` carrying admitted [`crate::settings`] so the declared `max_candidates_per_query` ceiling derives strictly from validated `DiscoveryPerSourceCandidateLimit` (`1..=256`).
//!   - `PexDiscoveryDeclarationReturn = DiscoveryDeclaration` (infallible total return because admitted `PexDiscoverySettings` already holds a validated `DiscoveryPerSourceCandidateLimit` and `DiscoveryDeclaration::from_spec` enforces every member, slot, codec, bound, inner-expectation, and post-admission failure invariant by construction).
//!   - `PexDiscoveryDeclarationFn = fn(&PexDiscoveryDeclarationDeps, PexDiscoveryDeclarationParams, PexDiscoveryDeclarationPayload) -> PexDiscoveryDeclarationReturn`.
//!   - `pub fn build_pex_discovery_declaration(deps: &PexDiscoveryDeclarationDeps, params: PexDiscoveryDeclarationParams, payload: PexDiscoveryDeclarationPayload) -> PexDiscoveryDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `PexDiscoveryDeclarationDeps`, `PexDiscoveryDeclarationParams`, and `PexDiscoveryDeclarationPayload`.
//!   - `build_default_pex_discovery_declaration` constructing the default PEX `DiscoveryDeclaration` over `PexDiscoverySettings::defaults()`, and `mock_build_pex_discovery_declaration` conforming to `PexDiscoveryDeclarationFn`.
//!
//! Branches (`build_pex_discovery_declaration`):
//! - `BRANCH-PEX-DECLARATION-CONSTRUCT`: Condition: `build_pex_discovery_declaration(deps, params, payload)` is called with admitted `payload.settings: PexDiscoverySettings` from [`crate::settings`].
//!   Decision: builds `DiscoveryDeclarationSpecParams` with `member: DiscoveryDeclaredMember::Pex` (binding `DiscoveryIdentifier::Pex` and `DiscoveryInnerServiceExpectation::None`), `primary_accepted_query_form: PEX_PRIMARY_ACCEPTED_QUERY_FORM`, `additional_accepted_query_forms` populated from `PEX_ACCEPTED_QUERY_FORMS` (all `12` `SwarmLocatorKind::BitTorrentV1` variants, excluding all `12` `SwarmLocatorKind::MerkleStreamNative` variants), and `emission_policy: PEX_EMISSION_POLICY` (`CandidatePeerPolicy::ObservedUnfiltered`).
//!   Binds `primary_output_codec: PEX_PRIMARY_OUTPUT_CODEC` (`SwarmCodecKind::FieldFrame`), `additional_output_codecs` from `PEX_SUPPORTED_OUTPUT_CODECS` (`FieldFrame` and `EvmAbi`), `max_candidates_per_query: payload.settings.max_candidates_per_query()`, `effect_posture: PEX_EFFECT_POSTURE` (`DiscoveryEffectPosture::ReadOnlyNonIrreversible`), and `crash_repetition: PEX_CRASH_REPETITION` (`DiscoveryCrashRepetition::SafeIdempotentRetry`), delegating to `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`] (setting `can_raise_post_admission_failure == true`).
//!   Dependency: `PexDiscoverySettings::max_candidates_per_query` from [`crate::settings`], `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`].
//!   Outcome: returns `DiscoveryDeclaration` with `identifier() == DiscoveryIdentifier::Pex`, `inner_service_expectation() == &DiscoveryInnerServiceExpectation::None`, `effect_posture() == DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() == DiscoveryCrashRepetition::SafeIdempotentRetry`, `can_raise_post_admission_failure() == true`, `emission_policy() == CandidatePeerPolicy::ObservedUnfiltered`, `accepted_query_forms()` containing exactly the `12` `BitTorrentV1` variants of `PEX_ACCEPTED_QUERY_FORMS` (inheriting `CommitmentSchemeId` from `DiscoveryInputSlot::LocatorQuery` into `DiscoveryMemberOutputForm::ObservedUnfiltered` and refusing all `12` `MerkleStreamNative` variants), `supported_output_codecs()` containing both `SwarmCodecKind::FieldFrame` and `SwarmCodecKind::EvmAbi`, and `max_candidates_per_query() == payload.settings.max_candidates_per_query().get()`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationSpecParams, DiscoveryDeclaredMember,
};

pub use self::interface::{
    PEX_ACCEPTED_QUERY_FORMS, PEX_CRASH_REPETITION, PEX_DISCOVERY_IDENTIFIER, PEX_EFFECT_POSTURE,
    PEX_EMISSION_POLICY, PEX_PRIMARY_ACCEPTED_QUERY_FORM, PEX_PRIMARY_OUTPUT_CODEC,
    PEX_SUPPORTED_OUTPUT_CODECS, PexDiscoveryDeclarationDeps, PexDiscoveryDeclarationFn,
    PexDiscoveryDeclarationParams, PexDiscoveryDeclarationPayload, PexDiscoveryDeclarationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PexDiscoveryDeclarationDepsOverrides, PexDiscoveryDeclarationParamsOverrides,
    PexDiscoveryDeclarationPayloadOverrides, build_default_pex_discovery_declaration,
    build_pex_discovery_declaration_deps, build_pex_discovery_declaration_params,
    build_pex_discovery_declaration_payload, mock_build_pex_discovery_declaration,
};

/// Derives a validated static [`DiscoveryDeclaration`] for `DiscoveryIdentifier::Pex` strictly from
/// admitted [`PexDiscoverySettings`](crate::settings::PexDiscoverySettings) and static protocol
/// constants with zero network, socket, clock, transport-engine, or sibling adapter handles.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-PEX-DECLARATION-CONSTRUCT
/// // Contract: build_pex_discovery_declaration derives a validated DiscoveryDeclaration for DiscoveryIdentifier::Pex accepting all 12 BitTorrentV1 query forms, refusing MerkleStreamNative forms, emitting ObservedUnfiltered candidates over both codecs, and matching admitted settings max_candidates_per_query verbatim.
/// // Arrange: fieldless deps/params, admitted PEX settings capped at 32 candidates, one BitTorrentV1 query form, and one MerkleStreamNative query form.
/// // Act: call build_pex_discovery_declaration and check accepts_query_form on both query forms.
/// // Assert: identifier is Pex, inner expectation is None, max_candidates_per_query is 32, accepted_query_forms has 12 entries, BitTorrentV1 is accepted, and MerkleStreamNative is refused.
/// use adapter_discovery_pex::declaration::{
///     PEX_ACCEPTED_QUERY_FORMS, PEX_CRASH_REPETITION, PEX_DISCOVERY_IDENTIFIER,
///     PEX_EFFECT_POSTURE, PEX_EMISSION_POLICY, PEX_PRIMARY_ACCEPTED_QUERY_FORM,
///     PexDiscoveryDeclarationDeps, PexDiscoveryDeclarationParams,
///     PexDiscoveryDeclarationPayload, build_pex_discovery_declaration,
/// };
/// use adapter_discovery_pex::settings::{
///     AdmitPexDiscoverySettingsDeps, AdmitPexDiscoverySettingsParams,
///     admit_pex_discovery_settings,
/// };
/// use discovery_port::declaration::{
///     DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_pex_discovery_settings(
///     &AdmitPexDiscoverySettingsDeps {},
///     AdmitPexDiscoverySettingsParams {},
///     json!({ "max_candidates_per_query": 32 }),
/// )
/// .expect("valid settings JSON admits");
/// let deps = PexDiscoveryDeclarationDeps {};
/// let params = PexDiscoveryDeclarationParams {};
/// let payload = PexDiscoveryDeclarationPayload { settings };
/// let merkle_native = DiscoveryLocatorQueryForm::RootOnly {
///     locator_kind: SwarmLocatorKind::MerkleStreamNative,
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
///
/// // Act
/// let declaration = build_pex_discovery_declaration(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), PEX_DISCOVERY_IDENTIFIER);
/// assert_eq!(
///     declaration.inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// assert_eq!(declaration.effect_posture(), PEX_EFFECT_POSTURE);
/// assert_eq!(declaration.crash_repetition(), PEX_CRASH_REPETITION);
/// assert!(declaration.can_raise_post_admission_failure());
/// assert_eq!(declaration.emission_policy(), PEX_EMISSION_POLICY);
/// assert_eq!(declaration.accepted_query_forms().len(), PEX_ACCEPTED_QUERY_FORMS.len());
/// assert!(declaration.accepts_query_form(PEX_PRIMARY_ACCEPTED_QUERY_FORM));
/// assert!(!declaration.accepts_query_form(merkle_native));
/// assert_eq!(declaration.max_candidates_per_query(), 32);
/// ```
#[must_use]
pub fn build_pex_discovery_declaration(
    deps: &PexDiscoveryDeclarationDeps,
    params: PexDiscoveryDeclarationParams,
    payload: PexDiscoveryDeclarationPayload,
) -> PexDiscoveryDeclarationReturn {
    let PexDiscoveryDeclarationDeps {} = *deps;
    let PexDiscoveryDeclarationParams {} = params;

    DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams {
        member: DiscoveryDeclaredMember::Pex,
        primary_accepted_query_form: PEX_PRIMARY_ACCEPTED_QUERY_FORM,
        additional_accepted_query_forms: BTreeSet::from(PEX_ACCEPTED_QUERY_FORMS),
        emission_policy: PEX_EMISSION_POLICY,
        primary_output_codec: PEX_PRIMARY_OUTPUT_CODEC,
        additional_output_codecs: BTreeSet::from(PEX_SUPPORTED_OUTPUT_CODECS),
        max_candidates_per_query: payload.settings.max_candidates_per_query(),
        effect_posture: PEX_EFFECT_POSTURE,
        crash_repetition: PEX_CRASH_REPETITION,
    })
}
