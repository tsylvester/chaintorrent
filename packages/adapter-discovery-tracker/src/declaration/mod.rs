//! Static `DiscoveryDeclaration` producer (`DiscoveryIdentifier::Tracker`, `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::None`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`discovery_port::declaration`].
//!
//! This folder owns the pre-fold static member declaration for the HTTP/UDP tracker discovery adapter: deriving a validated `DiscoveryDeclaration` strictly from admitted `TrackerDiscoverySettings` ([`crate::settings`]) and static protocol constants with zero network, socket, clock, transport-engine, or sibling adapter handles.
//! Separating static tracker declaration production from `adapter-discovery-tracker/adapter` allows the composition root to collect declarations and execute the pre-fold DAG fold ahead of constructing live TCP/UDP tracker runtime handles, while guaranteeing that the per-query candidate ceiling declared to the fold matches the admitted settings value verbatim.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, and zero socket, HTTP/UDP protocol, runtime, or transport-engine types on the public surface):
//! - Static HTTP/UDP tracker member-declaration constants over [`discovery_port::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]:
//!   - `TRACKER_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::Tracker` (mapping bijectively to `DiscoverySourceId::Tracker` from [`protocol_products::swarm_locators`]).
//!   - `TRACKER_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered` (emitting raw wire-observed HTTP/UDP tracker announce peer endpoints as untrusted `ObservedUnfiltered` candidates so `discovery-port` peer admission applies bogon and reachability filtering centrally without aborting batch decodes on unroutable peer advertisements).
//!   - `TRACKER_EFFECT_POSTURE: DiscoveryEffectPosture = DiscoveryEffectPosture::ReadOnlyNonIrreversible` (HTTP/UDP tracker announce queries perform zero irreversible side effects and require zero durable single-use custody).
//!   - `TRACKER_CRASH_REPETITION: DiscoveryCrashRepetition = DiscoveryCrashRepetition::SafeIdempotentRetry` (read-only tracker announce queries retry safely under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `TRACKER_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm` (`DiscoveryLocatorQueryForm::RootOnly { locator_kind: SwarmLocatorKind::BitTorrentV1, scheme_id: CommitmentSchemeId::CtMerkle512_4kV1, codec_kind: SwarmCodecKind::FieldFrame }`, anchoring the non-empty accepted query-form set).
//!   - `TRACKER_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 12]` holding all `12` `SwarmLocatorKind::BitTorrentV1` variants of `DiscoveryLocatorQueryForm` in strictly ascending `Ord` order across all three scopes (`RootOnly`, `DeploymentCiphertext` binding `DeploymentIdFormDescriptor::CanonicalBytes64`, and `DeploymentSidecar` binding `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64`), both `CommitmentSchemeId` variants (`CtMerkle512_4kV1`, `Blake3Bao1k`), and both `SwarmCodecKind` variants (`FieldFrame`, `EvmAbi`).
//!     HTTP (BEP-3) and UDP (BEP-15) tracker announces address swarms exclusively by `20`-byte SHA-1 BitTorrent v1 infohash (`SwarmLocatorKind::BitTorrentV1`), whereas `SwarmLocatorKind::MerkleStreamNative` is reserved for native Merkle-streaming transport with no tracker infohash key, so excluding `SwarmLocatorKind::MerkleStreamNative` from `TRACKER_ACCEPTED_QUERY_FORMS` refuses native-stream queries at the pre-fold DAG fold rather than failing at runtime.
//!   - `TRACKER_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame` and `TRACKER_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL` (`FieldFrame` and `EvmAbi`, supporting both canonical wire encodings on emitted `CandidatePeerProduct` batches).
//! - Standalone four-slot declaration-producer function surface:
//!   - `TrackerDiscoveryDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): fieldless struct; pure pre-fold static declaration construction invokes zero injected ports.
//!   - `TrackerDiscoveryDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): fieldless struct; all tracker identity, query-form, policy, codec, and posture declarations are fixed static constants.
//!   - `TrackerDiscoveryDeclarationPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): `{ pub settings: TrackerDiscoverySettings }` carrying admitted [`crate::settings`] so the declared `max_candidates_per_query` ceiling derives strictly from validated `DiscoveryPerSourceCandidateLimit` (`1..=256`).
//!   - `TrackerDiscoveryDeclarationReturn = DiscoveryDeclaration` (infallible total return because admitted `TrackerDiscoverySettings` already holds a validated `DiscoveryPerSourceCandidateLimit` and `DiscoveryDeclaration::from_spec` enforces every member, slot, codec, bound, inner-expectation, and post-admission failure invariant by construction).
//!   - `TrackerDiscoveryDeclarationFn = fn(&TrackerDiscoveryDeclarationDeps, TrackerDiscoveryDeclarationParams, TrackerDiscoveryDeclarationPayload) -> TrackerDiscoveryDeclarationReturn`.
//!   - `pub fn build_tracker_discovery_declaration(deps: &TrackerDiscoveryDeclarationDeps, params: TrackerDiscoveryDeclarationParams, payload: TrackerDiscoveryDeclarationPayload) -> TrackerDiscoveryDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `TrackerDiscoveryDeclarationDeps`, `TrackerDiscoveryDeclarationParams`, and `TrackerDiscoveryDeclarationPayload`.
//!   - `build_default_tracker_discovery_declaration` constructing the default tracker `DiscoveryDeclaration` over `TrackerDiscoverySettings::defaults()`, and `mock_build_tracker_discovery_declaration` conforming to `TrackerDiscoveryDeclarationFn`.
//!
//! Branches (`build_tracker_discovery_declaration`):
//! - `BRANCH-TRACKER-DECLARATION-CONSTRUCT`: Condition: `build_tracker_discovery_declaration(deps, params, payload)` is called with admitted `payload.settings: TrackerDiscoverySettings` from [`crate::settings`].
//!   Decision: builds `DiscoveryDeclarationSpecParams` with `member: DiscoveryDeclaredMember::Tracker` (binding `DiscoveryIdentifier::Tracker` and `DiscoveryInnerServiceExpectation::None`), `primary_accepted_query_form: TRACKER_PRIMARY_ACCEPTED_QUERY_FORM`, `additional_accepted_query_forms` populated from `TRACKER_ACCEPTED_QUERY_FORMS` (all `12` `SwarmLocatorKind::BitTorrentV1` variants, excluding all `12` `SwarmLocatorKind::MerkleStreamNative` variants), and `emission_policy: TRACKER_EMISSION_POLICY` (`CandidatePeerPolicy::ObservedUnfiltered`).
//!   Binds `primary_output_codec: TRACKER_PRIMARY_OUTPUT_CODEC` (`SwarmCodecKind::FieldFrame`), `additional_output_codecs` from `TRACKER_SUPPORTED_OUTPUT_CODECS` (`FieldFrame` and `EvmAbi`), `max_candidates_per_query: payload.settings.max_candidates_per_query()`, `effect_posture: TRACKER_EFFECT_POSTURE` (`DiscoveryEffectPosture::ReadOnlyNonIrreversible`), and `crash_repetition: TRACKER_CRASH_REPETITION` (`DiscoveryCrashRepetition::SafeIdempotentRetry`), delegating to `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`] (setting `can_raise_post_admission_failure == true`).
//!   Dependency: `TrackerDiscoverySettings::max_candidates_per_query` from [`crate::settings`], `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`].
//!   Outcome: returns `DiscoveryDeclaration` with `identifier() == DiscoveryIdentifier::Tracker`, `inner_service_expectation() == &DiscoveryInnerServiceExpectation::None`, `effect_posture() == DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() == DiscoveryCrashRepetition::SafeIdempotentRetry`, `can_raise_post_admission_failure() == true`, `emission_policy() == CandidatePeerPolicy::ObservedUnfiltered`, `accepted_query_forms()` containing exactly the `12` `BitTorrentV1` variants of `TRACKER_ACCEPTED_QUERY_FORMS` (inheriting `CommitmentSchemeId` from `DiscoveryInputSlot::LocatorQuery` into `DiscoveryMemberOutputForm::ObservedUnfiltered` and refusing all `12` `MerkleStreamNative` variants), `supported_output_codecs()` containing both `SwarmCodecKind::FieldFrame` and `SwarmCodecKind::EvmAbi`, and `max_candidates_per_query() == payload.settings.max_candidates_per_query().get()`.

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
    TRACKER_ACCEPTED_QUERY_FORMS, TRACKER_CRASH_REPETITION, TRACKER_DISCOVERY_IDENTIFIER,
    TRACKER_EFFECT_POSTURE, TRACKER_EMISSION_POLICY, TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
    TRACKER_PRIMARY_OUTPUT_CODEC, TRACKER_SUPPORTED_OUTPUT_CODECS, TrackerDiscoveryDeclarationDeps,
    TrackerDiscoveryDeclarationFn, TrackerDiscoveryDeclarationParams,
    TrackerDiscoveryDeclarationPayload, TrackerDiscoveryDeclarationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    TrackerDiscoveryDeclarationDepsOverrides, TrackerDiscoveryDeclarationParamsOverrides,
    TrackerDiscoveryDeclarationPayloadOverrides, build_default_tracker_discovery_declaration,
    build_tracker_discovery_declaration_deps, build_tracker_discovery_declaration_params,
    build_tracker_discovery_declaration_payload, mock_build_tracker_discovery_declaration,
};

/// Constructs the validated pre-fold static [`DiscoveryDeclaration`] for
/// `DiscoveryIdentifier::Tracker` strictly from admitted
/// [`TrackerDiscoverySettings`](crate::settings::TrackerDiscoverySettings) and static protocol
/// constants with zero network, socket, clock, transport-engine, or sibling adapter handles.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-TRACKER-DECLARATION-CONSTRUCT
/// // Contract: build_tracker_discovery_declaration produces a Tracker DiscoveryDeclaration with ObservedUnfiltered emission, ReadOnlyNonIrreversible/SafeIdempotentRetry posture, zero inner service expectations, all 12 BitTorrentV1 query forms, zero MerkleStreamNative query forms, both output codecs, and max_candidates_per_query equal to settings.
/// // Arrange: fieldless deps/params, admitted settings capped at 32 candidates, one BitTorrentV1 query form, and one MerkleStreamNative query form.
/// // Act: invoke build_tracker_discovery_declaration and evaluate accepts_query_form on both query forms.
/// // Assert: declaration binds DiscoveryIdentifier::Tracker, DiscoveryInnerServiceExpectation::None, 12 accepted BitTorrentV1 query forms, 2 output codecs, max_candidates_per_query == 32, accepts the BitTorrentV1 form, and refuses the MerkleStreamNative form.
/// use adapter_discovery_tracker::declaration::{
///     TRACKER_ACCEPTED_QUERY_FORMS, TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
///     TrackerDiscoveryDeclarationDeps, TrackerDiscoveryDeclarationParams,
///     TrackerDiscoveryDeclarationPayload, build_tracker_discovery_declaration,
/// };
/// use adapter_discovery_tracker::settings::{
///     AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsParams,
///     TrackerDiscoverySettingsRefusal, admit_tracker_discovery_settings,
/// };
/// use discovery_port::declaration::{
///     DiscoveryCrashRepetition, DiscoveryEffectPosture, DiscoveryIdentifier,
///     DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{
///     CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
/// };
///
/// // Arrange
/// let settings_deps = AdmitTrackerDiscoverySettingsDeps {};
/// let settings_params = AdmitTrackerDiscoverySettingsParams {};
/// let settings = admit_tracker_discovery_settings(
///     &settings_deps,
///     settings_params,
///     serde_json::json!({ "max_candidates_per_query": 32 }),
/// )?;
/// let deps = TrackerDiscoveryDeclarationDeps {};
/// let params = TrackerDiscoveryDeclarationParams {};
/// let payload = TrackerDiscoveryDeclarationPayload { settings };
/// let native_form = DiscoveryLocatorQueryForm::RootOnly {
///     locator_kind: SwarmLocatorKind::MerkleStreamNative,
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
///
/// // Act
/// let declaration = build_tracker_discovery_declaration(&deps, params, payload);
/// let accepts_bt_v1 = declaration.accepts_query_form(TRACKER_PRIMARY_ACCEPTED_QUERY_FORM);
/// let accepts_native = declaration.accepts_query_form(native_form);
///
/// // Assert
/// assert_eq!(declaration.identifier(), DiscoveryIdentifier::Tracker);
/// assert_eq!(
///     declaration.inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// assert_eq!(
///     declaration.effect_posture(),
///     DiscoveryEffectPosture::ReadOnlyNonIrreversible
/// );
/// assert_eq!(
///     declaration.crash_repetition(),
///     DiscoveryCrashRepetition::SafeIdempotentRetry
/// );
/// assert!(declaration.can_raise_post_admission_failure());
/// assert_eq!(
///     declaration.emission_policy(),
///     CandidatePeerPolicy::ObservedUnfiltered
/// );
/// assert_eq!(
///     declaration.accepted_query_forms().len(),
///     TRACKER_ACCEPTED_QUERY_FORMS.len()
/// );
/// assert_eq!(declaration.supported_output_codecs().len(), 2);
/// assert_eq!(declaration.max_candidates_per_query(), 32);
/// assert!(accepts_bt_v1);
/// assert!(!accepts_native);
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
#[must_use]
pub fn build_tracker_discovery_declaration(
    deps: &TrackerDiscoveryDeclarationDeps,
    params: TrackerDiscoveryDeclarationParams,
    payload: TrackerDiscoveryDeclarationPayload,
) -> TrackerDiscoveryDeclarationReturn {
    let TrackerDiscoveryDeclarationDeps {} = *deps;
    let TrackerDiscoveryDeclarationParams {} = params;

    DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams {
        member: DiscoveryDeclaredMember::Tracker,
        primary_accepted_query_form: TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
        additional_accepted_query_forms: BTreeSet::from(TRACKER_ACCEPTED_QUERY_FORMS),
        emission_policy: TRACKER_EMISSION_POLICY,
        primary_output_codec: TRACKER_PRIMARY_OUTPUT_CODEC,
        additional_output_codecs: BTreeSet::from(TRACKER_SUPPORTED_OUTPUT_CODECS),
        max_candidates_per_query: payload.settings.max_candidates_per_query(),
        effect_posture: TRACKER_EFFECT_POSTURE,
        crash_repetition: TRACKER_CRASH_REPETITION,
    })
}
