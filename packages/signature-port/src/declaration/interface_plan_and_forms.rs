//! Typed non-empty domain-context bounds, context-policy bounds, component-exclusion sets, infallible stage plan parameters, narrowed scheme-scoped form closed sets, and eight-scheme declaration sum types for [`super`] (`CR-03@v3`, `LC08`, `S40`, `X33`).

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{SignatureIdentifier, SignatureLayerRole, SignatureOperationKind};
use super::interface_error::SignatureDeclarationError;

/// Fieldless parameters for [`NonEmptyDomainContextBounds::full_policy_range`] (`[1, 255]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FullNonEmptyDomainContextBoundsParams {}

/// Infallible single-octet exact-length parameters for [`NonEmptyDomainContextBounds::exact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactNonEmptyDomainContextBoundsParams {
    /// Non-zero single-octet exact domain-context byte width (`1..=255`).
    pub exact_bytes: NonZeroU8,
}

/// Boundary constructor parameters for [`NonEmptyDomainContextBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonEmptyDomainContextBoundsConstructorParams {
    /// Inclusive lower domain-context byte-length bound (`>= 1`).
    pub min_bytes: usize,
    /// Inclusive upper domain-context byte-length bound (`min_bytes..=255`).
    pub max_bytes: usize,
}

/// Two-arm boundary admission return type for [`NonEmptyDomainContextBounds::try_new`].
pub type NonEmptyDomainContextBoundsTryNewReturn =
    Result<NonEmptyDomainContextBounds, SignatureDeclarationError>;

/// Validated non-empty domain-context byte-width interval enforcing `1 <= min_bytes <= max_bytes <= 255` (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonEmptyDomainContextBounds {
    pub(super) min_bytes: usize,
    pub(super) max_bytes: usize,
}

/// Closed pairing of [`super::SignatureContextPolicy`] with a guaranteed-valid context byte-width interval (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureContextPolicyBounds {
    /// Non-empty domain-context policy paired with a sub-interval inside `1..=255` bytes.
    RequiredNonEmpty {
        /// Validated non-empty domain-context byte-width bounds (`1..=255`).
        declared_bounds: NonEmptyDomainContextBounds,
    },
    /// External-standard empty domain-context policy fixing `0..=0` bytes.
    EmptyExternalStandard,
}

/// Fieldless parameters for [`DeclaredComponentExclusions::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDeclaredComponentExclusionsParams {}

/// Boundary constructor parameters for [`DeclaredComponentExclusions::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredComponentExclusionsConstructorParams {
    /// Ordered set of `0..=MAX_DECLARED_COMPONENT_EXCLUSIONS` non-zero `64`-byte excluded component commitments (`S40`).
    pub commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Two-arm boundary admission return type for [`DeclaredComponentExclusions::try_new`].
pub type DeclaredComponentExclusionsTryNewReturn =
    Result<DeclaredComponentExclusions, SignatureDeclarationError>;

/// Validated `0..=MAX_DECLARED_COMPONENT_EXCLUSIONS` ordered set of non-zero `64`-byte `RFC 10073` composite-component commitments excluded from standalone reuse (`S40`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredComponentExclusions {
    pub(super) commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Infallible typed constructor parameters for [`super::SignatureStagePlanParams::new`] (`CR-03@v3`, `S40`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, S40, X33@v2, BRANCH-NON-EMPTY-CONTEXT-BOUNDS-CONSTRUCT-AND-TRY-NEW, BRANCH-DECLARED-COMPONENT-EXCLUSIONS-EMPTY-AND-TRY-NEW, BRANCH-STAGE-PLAN-PARAMS-INFALLIBLE-NEW
/// // Contract: SignatureStagePlanParams::new constructs stage plan parameters infallibly from typed NonEmptyDomainContextBounds, SignatureContextPolicyBounds, and DeclaredComponentExclusions, deriving required_replay_mode from layer_role.
/// // Arrange: NonZeroU8 exact context length 35 on PqAnchorRotationAndMigration with empty component exclusions.
/// // Act: construct NonEmptyDomainContextBounds::exact, DeclaredComponentExclusions::empty, and SignatureStagePlanParams::new.
/// // Assert: context_policy is RequiredNonEmpty, declared_context_bounds equals 35..=35, required_replay_mode equals Some(RotationCounter), and exclusions are empty.
/// use std::num::NonZeroU8;
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
/// use signature_port::declaration::{
///     DeclaredComponentExclusions, EmptyDeclaredComponentExclusionsParams,
///     ExactNonEmptyDomainContextBoundsParams, NonEmptyDomainContextBounds,
///     SignatureContextPolicy, SignatureContextPolicyBounds, SignatureLayerRole,
///     SignatureOperationKind, SignatureStagePlanParams, SignatureStagePlanParamsFromTypedParams,
/// };
///
/// // Arrange
/// let exact_len = NonZeroU8::new(35).expect("non-zero single-octet context width");
/// let bounds = NonEmptyDomainContextBounds::exact(ExactNonEmptyDomainContextBoundsParams {
///     exact_bytes: exact_len,
/// });
/// let exclusions = DeclaredComponentExclusions::empty(EmptyDeclaredComponentExclusionsParams {});
///
/// // Act
/// let plan = SignatureStagePlanParams::new(SignatureStagePlanParamsFromTypedParams {
///     operation: SignatureOperationKind::Sign,
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     context_policy_bounds: SignatureContextPolicyBounds::RequiredNonEmpty {
///         declared_bounds: bounds,
///     },
///     disallowed_component_exclusions: exclusions,
/// });
///
/// // Assert
/// assert_eq!(plan.context_policy(), SignatureContextPolicy::RequiredNonEmpty);
/// assert_eq!(plan.declared_context_bounds().min_bytes(), 35);
/// assert_eq!(plan.declared_context_bounds().max_bytes(), 35);
/// assert_eq!(plan.required_replay_mode(), Some(ReplayKeyingModeIdentifier::RotationCounter));
/// assert!(plan.disallowed_component_commitments().is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureStagePlanParamsFromTypedParams {
    /// Target port operation (`Sign` or `Verify`).
    pub operation: SignatureOperationKind,
    /// Target protocol, DID, voucher, chain-intent, PQ-rotation, or ingest layer role.
    pub layer_role: SignatureLayerRole,
    /// Guaranteed-valid domain-context policy and byte-width bounds pairing.
    pub context_policy_bounds: SignatureContextPolicyBounds,
    /// Validated bounded set of non-zero `64`-byte excluded composite-component commitments (`S40`).
    pub disallowed_component_exclusions: DeclaredComponentExclusions,
}

/// Closed narrowed signing-key form set for `SignatureSchemeId::MlDsa87` (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87SigningKeyForm {
    /// `32`-byte `ML-DSA-87` identity seed (`"ml_dsa_87_identity_seed"`).
    IdentitySeed,
    /// `4,896`-byte `ML-DSA-87` identity expanded signing key (`"ml_dsa_87_identity_expanded"`).
    IdentityExpanded,
    /// `32`-byte `ML-DSA-87` post-quantum anchor seed (`"ml_dsa_87_pq_anchor_seed"`).
    PqAnchorSeed,
    /// `4,896`-byte `ML-DSA-87` post-quantum anchor expanded signing key (`"ml_dsa_87_pq_anchor_expanded"`).
    PqAnchorExpanded,
}

/// Closed narrowed signing-key form set for `SignatureSchemeId::MlDsa65` (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa65SigningKeyForm {
    /// `32`-byte `ML-DSA-65` identity seed (`"ml_dsa_65_identity_seed"`).
    Seed,
    /// `4,032`-byte `ML-DSA-65` identity expanded signing key (`"ml_dsa_65_identity_expanded"`).
    Expanded,
}

/// Closed narrowed signing-key form set for `SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512` (`CR-03@v3`, `S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompositeMlDsa87P384SigningKeyForm {
    /// `80`-byte `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite seed (`"composite_mldsa87_p384_seed"`).
    Seed,
    /// `4,944`-byte `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite expanded signing key (`"composite_mldsa87_p384_expanded"`).
    Expanded,
}

/// Closed narrowed signing-key form set for `SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512` (`CR-03@v3`, `S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompositeMlDsa65P384SigningKeyForm {
    /// `80`-byte `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite seed (`"composite_mldsa65_p384_seed"`).
    Seed,
    /// `4,080`-byte `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite expanded signing key (`"composite_mldsa65_p384_expanded"`).
    Expanded,
}

/// Closed narrowed accepted-message form set for `SignatureSchemeId::MlDsa87` (`CR-03@v3`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87AcceptedMessageForm {
    /// Handshake and content layer with mandatory non-empty `1..=255`-byte context.
    HandshakeAndContentNonEmptyContext,
    /// `W3C CID v1.0` / `RFC 9964` DID profile with external-standard `0`-byte context.
    DidRfc9964EmptyContext,
    /// Claim-voucher attestation layer with mandatory non-empty `1..=255`-byte context.
    ClaimVoucherNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
    /// `Chain_PQ` native `ML-DSA-87` signed-intent layer with mandatory non-empty `1..=255`-byte context.
    ChainPqNativeIntentNonEmptyContext,
    /// `Chain_PQ` contract-signer PQ/hybrid intent layer with mandatory non-empty `1..=255`-byte context.
    ChainPqContractIntentNonEmptyContext,
    /// `pq_key_commitment` rotation and migration layer (`ML-DSA-87` only) with mandatory non-empty `1..=255`-byte context (`X33`).
    PqAnchorRotationNonEmptyContext,
}

/// Closed narrowed accepted-message form set for `SignatureSchemeId::MlDsa65` (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa65AcceptedMessageForm {
    /// Handshake and content layer with mandatory non-empty `1..=255`-byte context.
    HandshakeAndContentNonEmptyContext,
    /// `W3C CID v1.0` / `RFC 9964` DID profile with external-standard `0`-byte context.
    DidRfc9964EmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
    /// `Chain_PQ` contract-signer PQ/hybrid intent layer with mandatory non-empty `1..=255`-byte context.
    ChainPqContractIntentNonEmptyContext,
}

/// Closed narrowed accepted-message form set for `RFC 10073` `P-384` composite schemes (`CR-03@v3`, `S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompositeP384AcceptedMessageForm {
    /// Handshake and content layer with mandatory non-empty `1..=255`-byte context.
    HandshakeAndContentNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
    /// `Chain_PQ` contract-signer PQ/hybrid intent layer with mandatory non-empty `1..=255`-byte context.
    ChainPqContractIntentNonEmptyContext,
}

/// Closed narrowed accepted-message form set for `SignatureSchemeId::Ed25519` (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ed25519AcceptedMessageForm {
    /// Handshake and content layer with mandatory non-empty `1..=255`-byte context.
    HandshakeAndContentNonEmptyContext,
    /// Claim-voucher attestation layer with mandatory non-empty `1..=255`-byte context.
    ClaimVoucherNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
}

/// Closed narrowed accepted-message form set for `SignatureSchemeId::Secp256k1` (`CR-03@v3`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Secp256k1AcceptedMessageForm {
    /// Claim-voucher attestation layer with mandatory non-empty `1..=255`-byte context.
    ClaimVoucherNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
    /// `Base` chain `EIP-712` digest signed-intent form with `0`-byte context restricted strictly to `secp256k1`.
    BaseChainEip712DigestIntent,
}

/// Closed narrowed accepted-message form set for `SignatureSchemeId::EcdsaP256` and `SignatureSchemeId::EcdsaP384` (`CR-03@v3`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EcdsaNistAcceptedMessageForm {
    /// Claim-voucher attestation layer with mandatory non-empty `1..=255`-byte context.
    ClaimVoucherNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte context.
    BaseChainExplicitContextIntent,
    /// Upstream ingest attestation layer with external-standard `0`-byte context (`LC08`).
    UpstreamIngestEmptyContext,
    /// Upstream ingest attestation layer with mandatory non-empty `1..=255`-byte context (`LC08`).
    UpstreamIngestNonEmptyContext,
}

/// Closed eight-scheme declaration sum making empty or cross-scheme slot sets unrepresentable (`CR-03@v3`, `LC08`, `S40`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-MEMBER-DECLARATION-INFALLIBLE-NEW, BRANCH-CLOSED-SET-ORDER@v2
/// // Contract: SignatureMemberDeclaration::new constructs a scheme-valid member declaration infallibly from SignatureSchemeDeclarationForms without matching on member_identifier, and narrowed forms widen deterministically in ascending Ord order.
/// // Arrange: SignatureSchemeDeclarationForms::MlDsa87 over MlDsa87SigningKeyForm::ALL and MlDsa87AcceptedMessageForm::PqAnchorRotationNonEmptyContext.
/// // Act: construct SignatureMemberDeclaration::new and inspect scheme_id, collaborator_set, rotation authority, address-derivation/recovery flags, and widened signing-key forms.
/// // Assert: scheme_id is MlDsa87, collaborator_set is RandomSource, rotation authority is true, address derivation and recovery are false, widened signing-key and message forms match the 4 MlDsa87 signing-key forms and {PqAnchorRotationNonEmptyContext}, and MlDsa87SigningKeyForm::ALL ascends strictly under Ord.
/// use std::collections::BTreeSet;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     MlDsa87AcceptedMessageForm, MlDsa87SigningKeyForm, SignatureCollaboratorSet,
///     SignatureIdentifier, SignatureMemberDeclaration, SignatureMemberDeclarationFromSchemeParams,
///     SignatureMessageFormDescriptor, SignatureSchemeDeclarationForms,
/// };
///
/// // Arrange
/// let scheme_forms = SignatureSchemeDeclarationForms::MlDsa87 {
///     primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
///     additional_signing_key_forms: BTreeSet::from(MlDsa87SigningKeyForm::ALL),
///     primary_message_form: MlDsa87AcceptedMessageForm::PqAnchorRotationNonEmptyContext,
///     additional_message_forms: BTreeSet::new(),
/// };
///
/// // Act
/// let scheme_id = scheme_forms.scheme_id();
/// let declaration = SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams {
///     member_identifier: SignatureIdentifier::MlDsa87,
///     scheme_forms,
/// });
///
/// // Assert
/// assert_eq!(scheme_id, SignatureSchemeId::MlDsa87);
/// assert_eq!(declaration.collaborator_set(), SignatureCollaboratorSet::RandomSource);
/// assert!(declaration.has_pq_rotation_and_migration_authority());
/// assert!(!declaration.exposes_address_derivation());
/// assert!(!declaration.exposes_public_key_recovery());
/// assert_eq!(declaration.accepted_signing_key_forms().len(), 4);
/// assert_eq!(
///     declaration.accepted_message_forms(),
///     &BTreeSet::from([SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext])
/// );
/// assert!(
///     MlDsa87SigningKeyForm::ALL
///         .windows(2)
///         .all(|pair| pair[0] < pair[1])
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSchemeDeclarationForms {
    /// `SignatureSchemeId::MlDsa87` declaration forms.
    MlDsa87 {
        /// Guaranteed primary `ML-DSA-87` signing-key form.
        primary_signing_key_form: MlDsa87SigningKeyForm,
        /// Optional additional `ML-DSA-87` signing-key forms.
        additional_signing_key_forms: BTreeSet<MlDsa87SigningKeyForm>,
        /// Guaranteed primary `ML-DSA-87`-admitted message form.
        primary_message_form: MlDsa87AcceptedMessageForm,
        /// Optional additional `ML-DSA-87`-admitted message forms.
        additional_message_forms: BTreeSet<MlDsa87AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::MlDsa65` declaration forms.
    MlDsa65 {
        /// Guaranteed primary `ML-DSA-65` signing-key form.
        primary_signing_key_form: MlDsa65SigningKeyForm,
        /// Optional additional `ML-DSA-65` signing-key forms.
        additional_signing_key_forms: BTreeSet<MlDsa65SigningKeyForm>,
        /// Guaranteed primary `ML-DSA-65`-admitted message form.
        primary_message_form: MlDsa65AcceptedMessageForm,
        /// Optional additional `ML-DSA-65`-admitted message forms.
        additional_message_forms: BTreeSet<MlDsa65AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512` declaration forms (`S40`).
    CompositeMlDsa87EcdsaP384Sha512 {
        /// Guaranteed primary `.49` composite signing-key form.
        primary_signing_key_form: CompositeMlDsa87P384SigningKeyForm,
        /// Optional additional `.49` composite signing-key forms.
        additional_signing_key_forms: BTreeSet<CompositeMlDsa87P384SigningKeyForm>,
        /// Guaranteed primary `P-384` composite-admitted message form.
        primary_message_form: CompositeP384AcceptedMessageForm,
        /// Optional additional `P-384` composite-admitted message forms.
        additional_message_forms: BTreeSet<CompositeP384AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512` declaration forms (`S40`).
    CompositeMlDsa65EcdsaP384Sha512 {
        /// Guaranteed primary `.46` composite signing-key form.
        primary_signing_key_form: CompositeMlDsa65P384SigningKeyForm,
        /// Optional additional `.46` composite signing-key forms.
        additional_signing_key_forms: BTreeSet<CompositeMlDsa65P384SigningKeyForm>,
        /// Guaranteed primary `P-384` composite-admitted message form.
        primary_message_form: CompositeP384AcceptedMessageForm,
        /// Optional additional `P-384` composite-admitted message forms.
        additional_message_forms: BTreeSet<CompositeP384AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::Ed25519` declaration forms (paired with unique `SigningKeyFormDescriptor::Ed25519IdentitySeed`).
    Ed25519 {
        /// Guaranteed primary `Ed25519`-admitted message form.
        primary_message_form: Ed25519AcceptedMessageForm,
        /// Optional additional `Ed25519`-admitted message forms.
        additional_message_forms: BTreeSet<Ed25519AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::Secp256k1` declaration forms (paired with unique `SigningKeyFormDescriptor::Secp256k1IdentityScalar`).
    Secp256k1 {
        /// Guaranteed primary `secp256k1`-admitted message form.
        primary_message_form: Secp256k1AcceptedMessageForm,
        /// Optional additional `secp256k1`-admitted message forms.
        additional_message_forms: BTreeSet<Secp256k1AcceptedMessageForm>,
    },
    /// `SignatureSchemeId::EcdsaP256` declaration forms (paired with unique `SigningKeyFormDescriptor::EcdsaP256IdentityScalar`, `LC08`).
    EcdsaP256 {
        /// Guaranteed primary `ECDSA-P256`-admitted message form.
        primary_message_form: EcdsaNistAcceptedMessageForm,
        /// Optional additional `ECDSA-P256`-admitted message forms.
        additional_message_forms: BTreeSet<EcdsaNistAcceptedMessageForm>,
    },
    /// `SignatureSchemeId::EcdsaP384` declaration forms (paired with unique `SigningKeyFormDescriptor::EcdsaP384IdentityScalar`, `LC08`).
    EcdsaP384 {
        /// Guaranteed primary `ECDSA-P384`-admitted message form.
        primary_message_form: EcdsaNistAcceptedMessageForm,
        /// Optional additional `ECDSA-P384`-admitted message forms.
        additional_message_forms: BTreeSet<EcdsaNistAcceptedMessageForm>,
    },
}

/// Infallible scheme-typed constructor parameters for [`super::SignatureMemberDeclaration::new`] (`CR-03@v3`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureMemberDeclarationFromSchemeParams {
    /// Concrete member identifier stored directly without matching on `member_identifier`.
    pub member_identifier: SignatureIdentifier,
    /// Closed scheme-scoped signing-key and message-transcript declaration forms.
    pub scheme_forms: SignatureSchemeDeclarationForms,
}
