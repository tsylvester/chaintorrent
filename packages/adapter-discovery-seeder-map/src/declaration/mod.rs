//! Static `DiscoveryDeclaration` producer (`DiscoveryIdentifier::SeederMap`, `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::SeederMapChainLocators`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`chain_port::ledger_views`], [`chain_port::declaration`], and [`discovery_port::declaration`].
//!
//! This folder owns the pre-fold static member declaration for the Layer-2 `seeder_map` peer-discovery adapter (`BS16@v2`): deriving a validated `DiscoveryDeclaration` strictly from admitted `SeederMapDiscoverySettings` ([`crate::settings`]) and static protocol constants with zero network, RPC, clock, transport-engine, or sibling adapter handles.
//! Separating static `seeder_map` declaration production from `adapter-discovery-seeder-map/adapter` allows the composition root to collect declarations and execute the pre-fold DAG fold ahead of constructing live chain-backed discovery handles, while guaranteeing that the declared `SeederMapInnerChainReadExpectation` (`Deployment.locators` lookup `BS20@v2` and `OverlayRelay` `EndpointId` commitments `BS16@v2` with zero Layer-1 raw `ip:port` literals or static seeder snapshots `BX09`, `BX12`), `minimum_settlement_tier` floor, and `max_candidates_per_query` ceiling match the admitted settings verbatim.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `BS16@v2`
//! - `BS20@v2`
//! - `BX09`
//! - `BX12`
//!
//! Architectural surface and owned types (zero production `Default` implementations, and zero RPC, socket, runtime, transport-engine, or sibling adapter types on the public surface):
//! - Static Layer-2 `seeder_map` member-declaration and inner `chain-port` alignment constants over [`discovery_port::declaration`], [`chain_port::declaration`], [`chain_port::ledger_views`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]:
//!   - `SEEDER_MAP_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::SeederMap` (mapping bijectively to `DiscoverySourceId::SeederMap` from [`protocol_products::swarm_locators`]).
//!   - `SEEDER_MAP_DEPLOYMENT_ID_FORM: DeploymentIdFormDescriptor = DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] (binding authenticated on-chain `Deployment.locators` queries to registry-assigned `64`-byte `DeploymentId` records).
//!   - `SEEDER_MAP_INNER_CHAIN_OPERATION: ChainOperation = ChainOperation::ReadDeploymentAndLocators`, `SEEDER_MAP_INNER_CHAIN_EFFECT_POSTURE: ChainEffectPosture = ChainEffectPosture::ReadOnlyExternalView`, and `SEEDER_MAP_INNER_CHAIN_CRASH_REPETITION: ChainCrashRepetitionPolicy = ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery` from [`chain_port::declaration`], aligned with `SEEDER_MAP_SUPPORTED_CHAIN_IDENTIFIERS: [ChainIdentifier; 2] = ChainIdentifier::ALL` (`Base` and `ChainPq` from [`chain_port::ledger_views`], both exposing read-only `DeploymentLocatorsView` records with `DeploymentIdFormDescriptor::CanonicalBytes64` and magnet-sufficient `SwarmLocatorProduct`s).
//!   - `SEEDER_MAP_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered` (emitting off-chain resolved `OverlayRelay` peer endpoints as untrusted `ObservedUnfiltered` candidates so `discovery-port` peer admission applies stage-configured reachability filtering centrally without aborting batch decodes, keeping `seeder_map` structurally compatible with both `LocalNetwork` and `GlobalUnicast` stage peer-admission policies).
//!   - `SEEDER_MAP_EFFECT_POSTURE: DiscoveryEffectPosture = DiscoveryEffectPosture::ReadOnlyNonIrreversible` (read-only `Deployment.locators` lookups and Layer-2 `seeder_map` resolution perform zero irreversible side effects and require zero durable single-use custody).
//!   - `SEEDER_MAP_CRASH_REPETITION: DiscoveryCrashRepetition = DiscoveryCrashRepetition::SafeIdempotentRetry` (read-only `seeder_map` queries retry safely under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM: DeploymentScopedLocatorForm` (`DeploymentScopedLocatorForm::DeploymentCiphertext { locator_kind: SwarmLocatorKind::BitTorrentV1, scheme_id: CommitmentSchemeId::CtMerkle512_4kV1, codec_kind: SwarmCodecKind::FieldFrame, deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64 }`, anchoring the non-empty expected chain-locator form set).
//!   - `SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS: [DeploymentScopedLocatorForm; 16] = DeploymentScopedLocatorForm::ALL` holding all `16` deployment-scoped `DeploymentScopedLocatorForm` variants in strictly ascending `Ord` order across `DeploymentCiphertext` and `DeploymentSidecar`, both `SwarmLocatorKind` variants (`BitTorrentV1`, `MerkleStreamNative`), both `CommitmentSchemeId` variants (`CtMerkle512_4kV1`, `Blake3Bao1k`), and both `SwarmCodecKind` variants (`FieldFrame`, `EvmAbi`).
//!     On-chain `Hash-Card` `Deployment.locators` records (`BS20@v2`) are keyed strictly by an authenticated `DeploymentId` and carry both `BitTorrentV1` magnet-sufficient locators and `MerkleStreamNative` locators with zero embedded `x.pe=`, zero Layer-1 raw `ip:port` literals (`BX09`), and zero static seeder snapshots (`BX12`).
//!   - `SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm` (`SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM.to_discovery_query_form()`) and `SEEDER_MAP_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 16]` holding all `16` deployment-scoped `DiscoveryLocatorQueryForm` variants (`DeploymentCiphertext` and `DeploymentSidecar`) in strictly ascending `Ord` order while excluding all `8` `DiscoveryLocatorQueryForm::RootOnly` variants.
//!     `RootOnly` queries carry no `DeploymentId` and cannot address an on-chain `Deployment.locators` record, so excluding all `8` `RootOnly` variants from `SEEDER_MAP_ACCEPTED_QUERY_FORMS` refuses unaddressable root-only queries at the pre-fold DAG fold rather than failing at runtime.
//!   - `SEEDER_MAP_SUPPORTED_ENDPOINT_KINDS: [CandidatePeerEndpointKind; 1] = [CandidatePeerEndpointKind::OverlayRelay]` (restricting `SeederMapInnerChainReadExpectation::supported_endpoint_kinds` strictly to `OverlayRelay` `64`-byte `512`-bit `BS16@v2` `EndpointId` commitments resolved dynamically off-chain, excluding raw Layer-1 `Ipv4`/`Ipv6` `ip:port` literals `BX09` and static seeder snapshots `BX12`).
//!   - `SEEDER_MAP_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame` and `SEEDER_MAP_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL` (`FieldFrame` and `EvmAbi`, supporting both canonical wire encodings on emitted `CandidatePeerProduct` batches).
//! - Standalone four-slot declaration-producer function surface:
//!   - `SeederMapDiscoveryDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): fieldless struct; pure pre-fold static declaration construction invokes zero injected ports.
//!   - `SeederMapDiscoveryDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): fieldless struct; all `seeder_map` identity, deployment-scoped query-form, `OverlayRelay` endpoint-kind, inner chain-read alignment, policy, codec, and posture declarations are fixed static constants.
//!   - `SeederMapDiscoveryDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero `Default`): `{ pub settings: SeederMapDiscoverySettings }` carrying admitted [`crate::settings`] so the declared `minimum_settlement_tier` (`SettlementTierIdentifier`) and `max_candidates_per_query` (`DiscoveryPerSourceCandidateLimit`, `1..=256`) derive strictly from validated pre-fold settings.
//!   - `SeederMapDiscoveryDeclarationReturn = DiscoveryDeclaration` (infallible total return because admitted `SeederMapDiscoverySettings` already holds a validated `SettlementTierIdentifier` and `DiscoveryPerSourceCandidateLimit`, `SeederMapInnerChainReadExpectation::from_spec` enforces deployment-scoped locator forms and `CandidatePeerEndpointKind::OverlayRelay` inclusion by construction, and `DiscoveryDeclaration::from_spec` enforces every member, slot, codec, bound, inner-expectation, and post-admission failure invariant by construction).
//!   - `SeederMapDiscoveryDeclarationFn = fn(&SeederMapDiscoveryDeclarationDeps, SeederMapDiscoveryDeclarationParams, SeederMapDiscoveryDeclarationPayload) -> SeederMapDiscoveryDeclarationReturn`.
//!   - `pub fn build_seeder_map_discovery_declaration(deps: &SeederMapDiscoveryDeclarationDeps, params: SeederMapDiscoveryDeclarationParams, payload: SeederMapDiscoveryDeclarationPayload) -> SeederMapDiscoveryDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `SeederMapDiscoveryDeclarationDeps`, `SeederMapDiscoveryDeclarationParams`, and `SeederMapDiscoveryDeclarationPayload`.
//!   - `build_default_seeder_map_discovery_declaration` constructing the default Layer-2 `seeder_map` `DiscoveryDeclaration` over `SeederMapDiscoverySettings::defaults()`, and `mock_build_seeder_map_discovery_declaration` conforming to `SeederMapDiscoveryDeclarationFn`.
//!
//! Branches (`build_seeder_map_discovery_declaration`):
//! - `BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT`: Condition: `build_seeder_map_discovery_declaration(deps, params, payload)` is called with admitted `payload.settings: SeederMapDiscoverySettings` from [`crate::settings`].
//!   Decision: constructs `SeederMapInnerChainReadExpectation` via `SeederMapInnerChainReadExpectation::from_spec` from [`discovery_port::declaration`] with `deployment_id_form: SEEDER_MAP_DEPLOYMENT_ID_FORM` (`DeploymentIdFormDescriptor::CanonicalBytes64`), `minimum_settlement_tier: payload.settings.minimum_settlement_tier()`, `primary_chain_locator_form: SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM`, `additional_chain_locator_forms` populated from `SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS` (all `16` deployment-scoped `DeploymentScopedLocatorForm` variants, excluding `SwarmLocatorScope::RootOnly` by type), and empty `additional_endpoint_kinds` (binding `supported_endpoint_kinds` strictly to `{ CandidatePeerEndpointKind::OverlayRelay }`, `BS16@v2`, `BS20@v2`, `BX09`, `BX12`).
//!   Builds `DiscoveryDeclarationSpecParams` with `member: DiscoveryDeclaredMember::SeederMap(expectation)` (binding `DiscoveryIdentifier::SeederMap` and `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)` aligned with `ChainOperation::ReadDeploymentAndLocators` on `ChainIdentifier::{Base, ChainPq}`), `primary_accepted_query_form: SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM`, `additional_accepted_query_forms` populated from `SEEDER_MAP_ACCEPTED_QUERY_FORMS` (all `16` deployment-scoped variants, excluding all `8` `RootOnly` variants), and `emission_policy: SEEDER_MAP_EMISSION_POLICY` (`CandidatePeerPolicy::ObservedUnfiltered`).
//!   Binds `primary_output_codec: SEEDER_MAP_PRIMARY_OUTPUT_CODEC` (`SwarmCodecKind::FieldFrame`), `additional_output_codecs` from `SEEDER_MAP_SUPPORTED_OUTPUT_CODECS` (`FieldFrame` and `EvmAbi`), `max_candidates_per_query: payload.settings.max_candidates_per_query()`, `effect_posture: SEEDER_MAP_EFFECT_POSTURE` (`DiscoveryEffectPosture::ReadOnlyNonIrreversible`), and `crash_repetition: SEEDER_MAP_CRASH_REPETITION` (`DiscoveryCrashRepetition::SafeIdempotentRetry`), delegating to `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`] (setting `can_raise_post_admission_failure == true`).
//!   Dependency: `SeederMapDiscoverySettings::{minimum_settlement_tier, max_candidates_per_query}` from [`crate::settings`], `SeederMapInnerChainReadExpectation::from_spec` and `DiscoveryDeclaration::from_spec` from [`discovery_port::declaration`].
//!   Outcome: returns `DiscoveryDeclaration` with `identifier() == DiscoveryIdentifier::SeederMap`, `effect_posture() == DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() == DiscoveryCrashRepetition::SafeIdempotentRetry`, `can_raise_post_admission_failure() == true`, `emission_policy() == CandidatePeerPolicy::ObservedUnfiltered`, `supported_output_codecs()` containing both `SwarmCodecKind::FieldFrame` and `SwarmCodecKind::EvmAbi`, and `max_candidates_per_query() == payload.settings.max_candidates_per_query().get()`.
//!   Its `inner_service_expectation()` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators` with `deployment_id_form() == DeploymentIdFormDescriptor::CanonicalBytes64`, `minimum_settlement_tier() == payload.settings.minimum_settlement_tier()`, `expected_chain_locator_forms()` containing all `16` deployment-scoped `SwarmLocatorForm` variants and zero `RootOnly` variants, and `supported_endpoint_kinds()` containing strictly `CandidatePeerEndpointKind::OverlayRelay`; its `accepted_query_forms()` contains exactly the `16` deployment-scoped variants of `SEEDER_MAP_ACCEPTED_QUERY_FORMS` (inheriting `CommitmentSchemeId` from `DiscoveryInputSlot::LocatorQuery` into `DiscoveryMemberOutputForm::ObservedUnfiltered` and refusing all `8` `RootOnly` variants).

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationSpecParams, DiscoveryDeclaredMember,
    SeederMapInnerChainReadExpectation, SeederMapInnerChainReadExpectationSpecParams,
};

pub use self::interface::{
    SEEDER_MAP_ACCEPTED_QUERY_FORMS, SEEDER_MAP_CRASH_REPETITION, SEEDER_MAP_DEPLOYMENT_ID_FORM,
    SEEDER_MAP_DISCOVERY_IDENTIFIER, SEEDER_MAP_EFFECT_POSTURE, SEEDER_MAP_EMISSION_POLICY,
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS, SEEDER_MAP_INNER_CHAIN_CRASH_REPETITION,
    SEEDER_MAP_INNER_CHAIN_EFFECT_POSTURE, SEEDER_MAP_INNER_CHAIN_OPERATION,
    SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM, SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM,
    SEEDER_MAP_PRIMARY_OUTPUT_CODEC, SEEDER_MAP_SUPPORTED_CHAIN_IDENTIFIERS,
    SEEDER_MAP_SUPPORTED_ENDPOINT_KINDS, SEEDER_MAP_SUPPORTED_OUTPUT_CODECS,
    SeederMapDiscoveryDeclarationDeps, SeederMapDiscoveryDeclarationFn,
    SeederMapDiscoveryDeclarationParams, SeederMapDiscoveryDeclarationPayload,
    SeederMapDiscoveryDeclarationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SeederMapDiscoveryDeclarationDepsOverrides, SeederMapDiscoveryDeclarationParamsOverrides,
    SeederMapDiscoveryDeclarationPayloadOverrides, build_default_seeder_map_discovery_declaration,
    build_seeder_map_discovery_declaration_deps, build_seeder_map_discovery_declaration_params,
    build_seeder_map_discovery_declaration_payload, mock_build_seeder_map_discovery_declaration,
};

/// Pure pre-fold static declaration producer deriving a validated [`DiscoveryDeclaration`] for
/// [`DiscoveryIdentifier::SeederMap`](discovery_port::declaration::DiscoveryIdentifier::SeederMap)
/// strictly from admitted [`SeederMapDiscoverySettings`](crate::settings::SeederMapDiscoverySettings)
/// and static protocol constants (`SW-02@v2`, `BS16@v2`, `BS20@v2`, `BX09`, `BX12`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BS16@v2, BS20@v2, BX09, BX12, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// // Contract: build_seeder_map_discovery_declaration derives a validated DiscoveryDeclaration for DiscoveryIdentifier::SeederMap with deployment-scoped chain locators, OverlayRelay-only endpoints, and settings-derived minimum_settlement_tier and max_candidates_per_query.
/// // Arrange: fieldless deps/params and admitted default SeederMapDiscoverySettings.
/// // Act: call build_seeder_map_discovery_declaration.
/// // Assert: returns DiscoveryDeclaration for SeederMap with 16 deployment-scoped accepted query forms, OverlayRelay-only endpoints, Soft minimum_settlement_tier, and 64 max_candidates_per_query.
/// use std::collections::BTreeSet;
/// use adapter_discovery_seeder_map::declaration::{
///     SeederMapDiscoveryDeclarationDeps, SeederMapDiscoveryDeclarationParams,
///     SeederMapDiscoveryDeclarationPayload, build_seeder_map_discovery_declaration,
/// };
/// use adapter_discovery_seeder_map::settings::SeederMapDiscoverySettings;
/// use discovery_port::declaration::{
///     DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::swarm_locators::CandidatePeerEndpointKind;
///
/// // Arrange
/// let deps = SeederMapDiscoveryDeclarationDeps {};
/// let params = SeederMapDiscoveryDeclarationParams {};
/// let payload = SeederMapDiscoveryDeclarationPayload {
///     settings: SeederMapDiscoverySettings::defaults(),
/// };
///
/// // Act
/// let declaration = build_seeder_map_discovery_declaration(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), DiscoveryIdentifier::SeederMap);
/// assert_eq!(declaration.accepted_query_forms().len(), 16);
/// assert_eq!(declaration.max_candidates_per_query(), 64);
/// assert!(matches!(
///     declaration.inner_service_expectation(),
///     DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)
///         if expectation.minimum_settlement_tier() == SettlementTierIdentifier::Soft
///             && expectation.supported_endpoint_kinds()
///                 == &BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay])
/// ));
/// ```
#[must_use]
pub fn build_seeder_map_discovery_declaration(
    deps: &SeederMapDiscoveryDeclarationDeps,
    params: SeederMapDiscoveryDeclarationParams,
    payload: SeederMapDiscoveryDeclarationPayload,
) -> SeederMapDiscoveryDeclarationReturn {
    let SeederMapDiscoveryDeclarationDeps {} = *deps;
    let SeederMapDiscoveryDeclarationParams {} = params;

    let expectation = SeederMapInnerChainReadExpectation::from_spec(
        SeederMapInnerChainReadExpectationSpecParams {
            deployment_id_form: SEEDER_MAP_DEPLOYMENT_ID_FORM,
            minimum_settlement_tier: payload.settings.minimum_settlement_tier(),
            primary_chain_locator_form: SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM,
            additional_chain_locator_forms: SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS
                .into_iter()
                .collect(),
            additional_endpoint_kinds: BTreeSet::new(),
        },
    );

    DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams {
        member: DiscoveryDeclaredMember::SeederMap(expectation),
        primary_accepted_query_form: SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM,
        additional_accepted_query_forms: SEEDER_MAP_ACCEPTED_QUERY_FORMS.into_iter().collect(),
        emission_policy: SEEDER_MAP_EMISSION_POLICY,
        primary_output_codec: SEEDER_MAP_PRIMARY_OUTPUT_CODEC,
        additional_output_codecs: SEEDER_MAP_SUPPORTED_OUTPUT_CODECS.into_iter().collect(),
        max_candidates_per_query: payload.settings.max_candidates_per_query(),
        effect_posture: SEEDER_MAP_EFFECT_POSTURE,
        crash_repetition: SEEDER_MAP_CRASH_REPETITION,
    })
}
