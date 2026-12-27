//! Static pre-fold `IdentityMemberDeclaration` for `concrete-identity-publisher-authority` over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::compatibility_suite`], and [`identity_port::declaration`].
//!
//! This pre-fold concrete declaration folder constructs the validated static `IdentityMemberDeclaration` for `IdentityIdentifier::PublisherAuthority` (`DeploymentAuthorityPosture::ExplicitPublisher`, `IdentityFinalityMode::NonIrreversible`) from admitted zero-setting `PublisherAuthorityIdentitySettings` (`crate::settings`) without reading runtime payloads or performing side effects.
//! It declares `BindPublisherAuthority`, `ConstructDidAnchor`, and `VerifyDidAnchor` across both `SuiteChainFormsIdentifier::Evm` (`PrincipalIdFormDescriptor::EvmBytes20`) and `SuiteChainFormsIdentifier::ChainPq` (`PrincipalIdFormDescriptor::ProtocolBytes64`), Day-1 `ML-DSA-87` `PqKeyCommitmentFormDescriptor` anchors (`InitialMlDsa87Anchor`, `RotationGuardedMlDsa87`), and `W3C CID v1.0` `RFC 9964` `AKP` (`priv` forbidden, `SHA-512` thumbprint) and `Multikey` `DidDocumentAnchorFormDescriptor` profiles with `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` anchors.
//! It admits recipient-delivery-only `EnvelopePublicKeyFormDescriptor` and `PopStatementFormDescriptor` forms (excluding `Q17g` pairwise device-pairing forms), explicit nonce/counter `ReplayKeyingModeIdentifier` modes, strictly empty escrow and `SingleUseFormDescriptor` sets (zero `reconcile`, zero durable `StageIdempotencyKey` lease custody), and distinct `SecretCustodyClass::CustodyProtected` identity capability layers (`IW-01`, `IW-03`, `PC-01`, `S42`).
//!
//! Requirements:
//! - `IW-01`
//! - `IW-03`
//! - `PC-01`
//! - `S42`
//!
//! Architectural surface and owned types:
//! - Static member-declaration constants (each closed array in strictly ascending `Ord` order, computable strictly from declarations and admitted settings with zero runtime payload values):
//!   - Identity, posture, and finality constants: `PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER: IdentityIdentifier = IdentityIdentifier::PublisherAuthority`, `PUBLISHER_AUTHORITY_AUTHORITY_POSTURE: DeploymentAuthorityPosture = DeploymentAuthorityPosture::ExplicitPublisher`, `PUBLISHER_AUTHORITY_FINALITY_MODE: IdentityFinalityMode = IdentityFinalityMode::NonIrreversible`, `PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true`, and `PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false`.
//!     Rationale: publisher-authority identity binding performs zero irreversible side effects (so `consumed_single_use_forms` over [`boundary_wrappers::single_use_wrapper`] is strictly empty, `StageIdempotencyKey` over [`boundary_wrappers::idempotency_primitives`] carries fresh input alone with zero `ResumeByKey` path, and post-effect refusal is impossible), while runtime cryptographic, DID-JCS, and cross-slot validation can still raise a `ValueRefusal` or `PreEffectFailure` after plan admission.
//!   - Operation, chain, and principal constants: `PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS: [IdentityOperationKind; 3]` (`[BindPublisherAuthority, ConstructDidAnchor, VerifyDidAnchor]`, strictly excluding `CommitZeroMaintainerEscrow`), `PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS: [SuiteChainFormsIdentifier; 2]` (`[Evm, ChainPq]`), and `PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2]` (`[EvmBytes20, ProtocolBytes64]` matching `PublisherAuthorityIdentitySettings::protocol_principal_forms` from [`crate::settings`] and `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`]).
//!   - Binding, handshake, PQ-anchor, and DID-anchor form constants: `PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS: [PublisherAuthorityBindingFormDescriptor; 4]` (`PublisherAuthorityBindingFormDescriptor::ALL`), `PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS: [HandshakeKeyCommitmentFormDescriptor; 2]` (`[PostQuantumOrHybridHandshake, LaunchStageHandshake]`, strictly excluding `AnySchemeSigner` per `S42`), `PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS: [PqKeyCommitmentFormDescriptor; 2]` (`[InitialMlDsa87Anchor, RotationGuardedMlDsa87]` from [`protocol_products::key_commitment`]), and `PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS: [DidDocumentAnchorFormDescriptor; 3]` (`DidDocumentAnchorFormDescriptor::ALL` covering `OnChainJcsDigest`, `W3cCidRfc9964AkpProfile`, and `W3cCidMultikeyDocument`).
//!   - Recipient-envelope and PoP constants: `PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS: [EnvelopePublicKeyFormDescriptor; 5]` (`[ModuleLweCat5Recipient, ElGamalBls12_381Recipient, ElGamalBn254Recipient, AlternativeDDualRecipient, ModuleLweCat3Recipient]` from [`protocol_products::envelope_and_pop_forms`], strictly excluding `MlKem1024PairwiseEphemeral` and `MlKem1024P384PairwiseEphemeral`) and `PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS: [PopStatementFormDescriptor; 5]` (`[MlweCat5T1ShortKeyPop, SchnorrBls12_381Pop, SchnorrBn254Pop, AlternativeDDualPop, MlweCat3T1ShortKeyPop]`, strictly excluding `Q17g` pairwise device-binding forms).
//!   - Replay-keying, slot-relation, and capability-layer constants: `PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES: [ReplayKeyingModeIdentifier; 3]` (`ReplayKeyingModeIdentifier::ALL`), `PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS: [IdentitySlotRelation; 4]` (`[ChainFormsMatchesPrincipalWidth, EnvelopeKeyMatchesPopAlgebra, DistinctCapabilityLayersBound, DidProfileForbidsPrivateKeyAndMixedMethods]`, excluding escrow-only `EscrowForbidsMaintainerCommitmentAndFinderRights`), and `PUBLISHER_AUTHORITY_CAPABILITY_LAYERS: [IdentityCapabilityLayer; 7]` (`IdentityCapabilityLayer::ALL`, where every secret-bearing layer maps via `IdentityCapabilityLayer::custody_class` to `Some(SecretCustodyClass::CustodyProtected)` from [`boundary_wrappers::secret_wrapper`]).
//! - Standalone four-slot validating declaration signature and types:
//!   - `PublisherAuthorityIdentityDeclarationDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), fieldless because constructing the static pre-fold declaration invokes no external port.
//!   - `PublisherAuthorityIdentityDeclarationParams { pub expected_member_identifier: IdentityIdentifier }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`identity_port::declaration`].
//!   - `PublisherAuthorityIdentityDeclarationPayload { pub settings: PublisherAuthorityIdentitySettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::settings`], binding pre-fold declaration emission to admitted zero-setting configuration.
//!   - Named return and function aliases: `PublisherAuthorityIdentityDeclarationReturn` (`Result<IdentityMemberDeclaration, PublisherAuthorityIdentityDeclarationError>`) and `PublisherAuthorityIdentityDeclarationFn` (`fn(&PublisherAuthorityIdentityDeclarationDeps, PublisherAuthorityIdentityDeclarationParams, PublisherAuthorityIdentityDeclarationPayload) -> PublisherAuthorityIdentityDeclarationReturn`).
//!   - Primary validating function: `declare_publisher_authority_identity(deps: &PublisherAuthorityIdentityDeclarationDeps, params: PublisherAuthorityIdentityDeclarationParams, payload: PublisherAuthorityIdentityDeclarationPayload) -> PublisherAuthorityIdentityDeclarationReturn`.
//! - Distinct pre-fold declaration refusal error `PublisherAuthorityIdentityDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, separate from every family error and runtime value refusal):
//!   - `UnexpectedMemberIdentifier { expected: IdentityIdentifier, actual: IdentityIdentifier }`
//!   - `IdentityDeclaration(IdentityDeclarationError)` (surfacing the inner `IdentityDeclarationError` from [`identity_port::declaration`] unchanged via `std::error::Error::source`)
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `PublisherAuthorityIdentityDeclarationDeps`, `PublisherAuthorityIdentityDeclarationParams`, and `PublisherAuthorityIdentityDeclarationPayload`.
//!   - Standalone function mock `mock_declare_publisher_authority_identity` matching `PublisherAuthorityIdentityDeclarationFn`.
//!
//! Branches (`declare_publisher_authority_identity`):
//! - `BRANCH-DECLARATION-REFUSE-WRONG-MEMBER-IDENTIFIER`: Condition: `params.expected_member_identifier != IdentityIdentifier::PublisherAuthority` or `payload.settings.member_identifier() != IdentityIdentifier::PublisherAuthority`.
//!   Decision: enforces that this concrete declaration produces a member declaration solely for `IdentityIdentifier::PublisherAuthority` ahead of assembling `IdentityMemberDeclarationConstructorParams`.
//!   Dependency: `PublisherAuthorityIdentitySettings::member_identifier` from [`crate::settings`] and `IdentityIdentifier` from [`identity_port::declaration`].
//!   Outcome: returns `Err(PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier { expected: IdentityIdentifier::PublisherAuthority, actual })`.
//! - `BRANCH-DECLARATION-PROPAGATE-PORT-INVARIANT-REFUSAL`: Condition: `params.expected_member_identifier == IdentityIdentifier::PublisherAuthority`, `payload.settings.member_identifier() == IdentityIdentifier::PublisherAuthority`, and `IdentityMemberDeclaration::try_new` returns `Err(error)`.
//!   Decision: propagates any `IdentityDeclarationError` unchanged without synthesizing a partial or unvalidated declaration.
//!   Dependency: `IdentityMemberDeclaration::try_new` from [`identity_port::declaration`].
//!   Outcome: returns `Err(PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(error))`.
//! - `BRANCH-DECLARATION-ADMIT-STATIC-PUBLISHER-AUTHORITY`: Condition: `params.expected_member_identifier == IdentityIdentifier::PublisherAuthority`, `payload.settings.member_identifier() == IdentityIdentifier::PublisherAuthority`, and `IdentityMemberDeclaration::try_new` admits the static `ExplicitPublisher` declaration.
//!   Decision: assembles `IdentityMemberDeclarationConstructorParams` from `PUBLISHER_AUTHORITY_*` constants and `payload.settings.protocol_principal_forms()` (`EvmBytes20`, `ProtocolBytes64`), with strictly empty `accepted_escrow_forms`, `accepted_upstream_attestation_presences`, and `consumed_single_use_forms` (`SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]), and validates it via `IdentityMemberDeclaration::try_new` (`IW-01`, `IW-03`, `PC-01`, `S42`).
//!   Dependency: `PublisherAuthorityIdentitySettings::protocol_principal_forms` from [`crate::settings`] and `IdentityMemberDeclaration::try_new` from [`identity_port::declaration`].
//!   Outcome: returns `Ok(IdentityMemberDeclaration)` bound to `IdentityIdentifier::PublisherAuthority` and `DeploymentAuthorityPosture::ExplicitPublisher`.
//!
//! Branches (`PublisherAuthorityIdentityDeclarationError::fmt` for `std::fmt::Display` and `PublisherAuthorityIdentityDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY`: Condition: any `PublisherAuthorityIdentityDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message from `IdentityIdentifier::name` on `UnexpectedMemberIdentifier` or delegates to `IdentityDeclarationError::fmt` on `IdentityDeclaration`.
//!   Dependency: `IdentityIdentifier::name` and `IdentityDeclarationError::fmt` from [`identity_port::declaration`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`: Condition: `self` is `PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(inner)`.
//!   Decision: exhaustive `match` exposes the wrapped `IdentityDeclarationError` reference as the underlying error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-NONE`: Condition: `self` is `PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier { .. }`.
//!   Decision: exhaustive `match` identifies the refusal as originating directly in `concrete_identity_publisher_authority::declaration` with zero lower source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use self::interface::{
    PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES, PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
    PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL, PUBLISHER_AUTHORITY_CAPABILITY_LAYERS,
    PUBLISHER_AUTHORITY_FINALITY_MODE, PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER,
    PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT, PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS,
    PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS, PublisherAuthorityIdentityDeclarationDeps,
    PublisherAuthorityIdentityDeclarationError, PublisherAuthorityIdentityDeclarationFn,
    PublisherAuthorityIdentityDeclarationParams, PublisherAuthorityIdentityDeclarationPayload,
    PublisherAuthorityIdentityDeclarationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherAuthorityIdentityDeclarationDepsOverrides,
    PublisherAuthorityIdentityDeclarationParamsOverrides,
    PublisherAuthorityIdentityDeclarationPayloadOverrides,
    build_publisher_authority_identity_declaration_deps,
    build_publisher_authority_identity_declaration_params,
    build_publisher_authority_identity_declaration_payload,
    mock_declare_publisher_authority_identity,
};

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use identity_port::declaration::{
    IdentityIdentifier, IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
};

impl fmt::Display for PublisherAuthorityIdentityDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMemberIdentifier { expected, actual } => write!(
                formatter,
                "unexpected identity member identifier: expected {}, got {}",
                expected.name(),
                actual.name(),
            ),
            Self::IdentityDeclaration(inner) => fmt::Display::fmt(inner, formatter),
        }
    }
}

impl Error for PublisherAuthorityIdentityDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdentityDeclaration(inner) => Some(inner),
            Self::UnexpectedMemberIdentifier { .. } => None,
        }
    }
}

pub(super) fn admit_member_declaration(
    constructor_params: IdentityMemberDeclarationConstructorParams,
) -> PublisherAuthorityIdentityDeclarationReturn {
    IdentityMemberDeclaration::try_new(constructor_params)
        .map_err(PublisherAuthorityIdentityDeclarationError::IdentityDeclaration)
}

/// Validates and constructs the static pre-fold [`IdentityMemberDeclaration`] for [`IdentityIdentifier::PublisherAuthority`] (`DeploymentAuthorityPosture::ExplicitPublisher`, `IdentityFinalityMode::NonIrreversible`) from admitted zero-setting [`crate::settings::PublisherAuthorityIdentitySettings`] without reading runtime payloads or performing side effects (`IW-01`, `IW-03`, `PC-01`, `S42`).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-ADMIT-STATIC-PUBLISHER-AUTHORITY, BRANCH-DECLARATION-REFUSE-WRONG-MEMBER-IDENTIFIER, BRANCH-DECLARATION-ERROR-DISPLAY, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// // Contract: declare_publisher_authority_identity admits the static ExplicitPublisher declaration for PublisherAuthority with empty escrow and single-use sets and refuses wrong member identifiers with UnexpectedMemberIdentifier carrying no lower error source.
/// // Arrange: fieldless deps, PublisherAuthority and Escrow params, and admitted PublisherAuthorityIdentitySettings from b"{}".
/// // Act: invoke declare_publisher_authority_identity for both params and inspect Display and Error::source on the refusal.
/// // Assert: PublisherAuthority succeeds with ExplicitPublisher, NonIrreversible, Evm + ChainPq, empty escrow/single-use sets; Escrow returns UnexpectedMemberIdentifier with source() == None.
/// use std::collections::BTreeSet;
/// use std::error::Error as StdError;
/// use concrete_identity_publisher_authority::declaration::{
///     PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS, PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS,
///     PublisherAuthorityIdentityDeclarationDeps, PublisherAuthorityIdentityDeclarationError,
///     PublisherAuthorityIdentityDeclarationParams, PublisherAuthorityIdentityDeclarationPayload,
///     declare_publisher_authority_identity,
/// };
/// use concrete_identity_publisher_authority::settings::PublisherAuthorityIdentitySettings;
/// use identity_port::declaration::{IdentityFinalityMode, IdentityIdentifier};
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
///
/// // Arrange
/// let deps = PublisherAuthorityIdentityDeclarationDeps {};
/// let settings = PublisherAuthorityIdentitySettings::try_from_json_bytes(b"{}")?;
/// let payload = PublisherAuthorityIdentityDeclarationPayload { settings };
/// let valid_params = PublisherAuthorityIdentityDeclarationParams {
///     expected_member_identifier: IdentityIdentifier::PublisherAuthority,
/// };
/// let wrong_params = PublisherAuthorityIdentityDeclarationParams {
///     expected_member_identifier: IdentityIdentifier::Escrow,
/// };
///
/// // Act
/// let declaration = declare_publisher_authority_identity(&deps, valid_params, payload)?;
/// let refused = declare_publisher_authority_identity(&deps, wrong_params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), IdentityIdentifier::PublisherAuthority);
/// assert_eq!(
///     declaration.authority_posture(),
///     DeploymentAuthorityPosture::ExplicitPublisher
/// );
/// assert_eq!(
///     declaration.finality_mode(),
///     IdentityFinalityMode::NonIrreversible
/// );
/// assert_eq!(
///     declaration.supported_operations(),
///     &BTreeSet::from(PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS)
/// );
/// assert_eq!(
///     declaration.accepted_chain_forms(),
///     &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS)
/// );
/// assert!(declaration.accepted_escrow_forms().is_empty());
/// assert!(declaration.consumed_single_use_forms().is_empty());
/// let err = refused.expect_err("wrong member identifier must be refused");
/// assert_eq!(
///     err,
///     PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
///         expected: IdentityIdentifier::PublisherAuthority,
///         actual: IdentityIdentifier::Escrow,
///     }
/// );
/// assert!(err.to_string().contains("publisher_authority"));
/// assert!(err.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_publisher_authority_identity(
    deps: &PublisherAuthorityIdentityDeclarationDeps,
    params: PublisherAuthorityIdentityDeclarationParams,
    payload: PublisherAuthorityIdentityDeclarationPayload,
) -> PublisherAuthorityIdentityDeclarationReturn {
    let PublisherAuthorityIdentityDeclarationDeps {} = *deps;

    match params.expected_member_identifier {
        IdentityIdentifier::PublisherAuthority => {}
        IdentityIdentifier::Escrow => {
            return Err(
                PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
                    expected: IdentityIdentifier::PublisherAuthority,
                    actual: IdentityIdentifier::Escrow,
                },
            );
        }
    }

    match payload.settings.member_identifier() {
        IdentityIdentifier::PublisherAuthority => {}
        IdentityIdentifier::Escrow => {
            return Err(
                PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
                    expected: IdentityIdentifier::PublisherAuthority,
                    actual: IdentityIdentifier::Escrow,
                },
            );
        }
    }

    admit_member_declaration(IdentityMemberDeclarationConstructorParams {
        identifier: PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER,
        authority_posture: PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
        supported_operations: BTreeSet::from(PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS),
        accepted_chain_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS),
        accepted_principal_forms: BTreeSet::from(payload.settings.protocol_principal_forms()),
        accepted_publisher_binding_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS,
        ),
        accepted_handshake_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS),
        accepted_pq_anchor_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS),
        accepted_did_anchor_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS),
        accepted_envelope_public_key_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS,
        ),
        accepted_pop_statement_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS,
        ),
        accepted_escrow_forms: BTreeSet::new(),
        accepted_upstream_attestation_presences: BTreeSet::new(),
        accepted_replay_keying_modes: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES,
        ),
        required_slot_relations: BTreeSet::from(PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS),
        consumed_single_use_forms: BTreeSet::new(),
        finality_mode: PUBLISHER_AUTHORITY_FINALITY_MODE,
        can_raise_post_admission_refusal: PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL,
        refusal_can_follow_own_effect: PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT,
    })
}

const _: PublisherAuthorityIdentityDeclarationFn = declare_publisher_authority_identity;
