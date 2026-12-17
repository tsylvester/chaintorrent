//! Public dependency, custody-form, input-form, protocol-binding, DAG key-provenance, parameter, payload, accepted-output, composition-refusal, and function-pointer types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    CompositeComponentKeyCommitments, DigitalSignatureFormDescriptor, SignatureByteWidthBounds,
    SignatureCollaboratorSet, SignatureContextPolicy, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureOutputFormInheritance,
    SignatureStagePlanParams, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

pub(super) type InternalAcceptanceCheckReturn = Result<(), SignatureCompositionRefusal>;
pub(super) type InternalAcceptedSlotMessageReturn =
    Result<SignatureMessageFormDescriptor, SignatureCompositionRefusal>;

/// Fieldless collaborator-dependency bundle for [`super::accept_signature_forms`].
///
/// Pre-run DAG fold and pre-decode receipt acceptance are pure deterministic checks over static
/// member declarations, stage plan parameters, and closed form descriptors with zero
/// process-boundary or inner family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureAcceptanceDeps {}

/// Closed custody-wrapper form descriptor classifying how a `Sign` stage's `SigningKey` slot arrives (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, BRANCH-CUSTODY-FORM-PERSISTENT, BRANCH-CUSTODY-FORM-SINGLE-USE
/// // Contract: for_persistent_key and for_single_use_key project SigningKeyFormDescriptor into Persistent and SingleUse custody forms with matching secret_form and single_use_form projections.
/// // Arrange: SigningKeyFormDescriptor::MlDsa87IdentitySeed and a PublicUnscoped SingleUseFormDescriptor.
/// // Act: construct persistent and single-use custody forms and inspect secret_form() and single_use_form().
/// // Assert: persistent exposes Some(secret_form) and None single_use_form; single-use exposes Some(secret_form) and Some(single_use_form); public single-use exposes None secret_form and Some(public_single_use) single_use_form.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use signature_port::acceptance::SignatureSigningCustodyForm;
/// use signature_port::declaration::SigningKeyFormDescriptor;
///
/// // Arrange
/// let key_form = SigningKeyFormDescriptor::MlDsa87IdentitySeed;
/// let expected_secret = SecretFormDescriptor::IdentitySigningKey {
///     declared_byte_length: 105,
/// };
/// let public_single_use = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 128,
/// };
///
/// // Act
/// let persistent = SignatureSigningCustodyForm::for_persistent_key(key_form);
/// let single_use = SignatureSigningCustodyForm::for_single_use_key(key_form);
/// let public_custody = SignatureSigningCustodyForm::SingleUse {
///     single_use_form: public_single_use,
/// };
///
/// // Assert
/// assert_eq!(persistent.secret_form(), Some(expected_secret));
/// assert_eq!(persistent.single_use_form(), None);
/// assert_eq!(single_use.secret_form(), Some(expected_secret));
/// assert_eq!(
///     single_use.single_use_form(),
///     Some(SingleUseFormDescriptor::Unscoped {
///         secret_form: expected_secret,
///     })
/// );
/// assert_eq!(public_custody.secret_form(), None);
/// assert_eq!(public_custody.single_use_form(), Some(public_single_use));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSigningCustodyForm {
    /// Persistent [`crate::declaration::SigningKeyProduct`] custody backed by [`boundary_wrappers::secret_wrapper::SecretWrapper`].
    Persistent {
        /// Closed secret form descriptor governing custody class, material kind, and encoded frame byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Move-only [`crate::declaration::SingleUseSigningMaterial`] custody backed by [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`].
    SingleUse {
        /// Closed single-use form descriptor governing scope, payload confidentiality, and underlying secret form.
        single_use_form: SingleUseFormDescriptor,
    },
}

/// Closed input-slot form bundle for `SignatureOperationKind::Sign` stages (`CR-03`, `S40`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureSignInputForms {
    /// Closed signing-key product form descriptor.
    pub signing_key_form: SigningKeyFormDescriptor,
    /// Persistent secret-wrapper or move-only single-use custody form descriptor for `signing_key_form`.
    pub signing_custody_form: SignatureSigningCustodyForm,
    /// Closed context- and replay-bound unsigned message-transcript form descriptor.
    pub message_form: SignatureMessageFormDescriptor,
}

/// Closed input-slot form bundle for `SignatureOperationKind::Verify` stages requiring an explicit verifying-key slot across all eight schemes (`CR-03`, `S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureVerifyInputForms {
    /// Explicit closed verifying-key form descriptor (required across all eight schemes including `Secp256k1` with zero public-key recovery).
    pub verifying_key_form: VerifyingKeyFormDescriptor,
    /// Closed context- and replay-bound unsigned message-transcript form descriptor.
    pub message_form: SignatureMessageFormDescriptor,
    /// Closed digital-signature form descriptor.
    pub signature_form: DigitalSignatureFormDescriptor,
}

/// Closed operation-discriminated input-slot form bundle consumed by [`super::accept_signature_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureInputForms {
    /// Input-slot form descriptors for digital signature generation (`Sign`).
    Sign(SignatureSignInputForms),
    /// Input-slot form descriptors for digital signature verification (`Verify`).
    Verify(SignatureVerifyInputForms),
}

/// Closed cross-family companion protocol-product form binding checked during the pre-run DAG fold (`CR-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureProtocolFormBinding {
    /// Companion [`protocol_products::key_commitment::HandshakeKeyCommitment`] form binding.
    HandshakeCommitment(HandshakeKeyCommitmentFormDescriptor),
    /// Companion [`protocol_products::key_commitment::PqKeyCommitment`] form binding (`ML-DSA-87` rotation/migration only, `X33`).
    PqAnchorCommitment(PqKeyCommitmentFormDescriptor),
    /// Companion [`protocol_products::key_commitment::DidDocumentAnchor`] form binding (`RFC 9964` / `Multikey` DID profile).
    DidAnchor(DidDocumentAnchorFormDescriptor),
    /// Companion [`protocol_products::intent_and_voucher_forms::SignedIntentProduct`] form binding.
    SignedIntent(SignedIntentFormDescriptor),
    /// Companion [`protocol_products::intent_and_voucher_forms::ClaimVoucherProduct`] form binding.
    ClaimVoucher(ClaimVoucherFormDescriptor),
    /// Companion [`protocol_products::deployment_identity::PrincipalId`] width form binding.
    PrincipalWidth(PrincipalIdFormDescriptor),
}

/// Optional DAG key-commitment provenance bundle enforcing `RFC 10073` `.49`/`.46` `P-384` component-key non-reuse (`S40`) and `Verify` signer provenance in the pre-run fold.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureKeyProvenance {
    /// Non-zero `64`-byte commitment of the active `SigningKey` or `VerifyingKey` slot.
    pub active_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Optional non-zero `64`-byte signer commitment declared for a `Verify` stage's `DigitalSignature` slot (`None` on `Sign`).
    pub signature_signer_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Required non-zero `(mldsa_component_commitment, p384_component_commitment)` pair on composite stages (`None` on standalone single-scheme stages, `S40`).
    pub composite_components: Option<CompositeComponentKeyCommitments>,
    /// Bounded (`<= MAX_DECLARED_COMPONENT_EXCLUSIONS`) ordered set of non-zero peer standalone single-scheme key commitments in the DAG (`S40`).
    pub peer_standalone_key_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Bounded (`<= MAX_DECLARED_COMPONENT_EXCLUSIONS`) ordered set of non-zero peer composite component key commitments in the DAG (`S40`).
    pub peer_composite_component_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Fixed stage parameters pairing the selected member declaration, stage plan parameters, and wired collaborator bundle (`CR-03`, `S40`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureAcceptanceParams {
    /// Selected member's static [`SignatureMemberDeclaration`].
    pub declaration: SignatureMemberDeclaration,
    /// Validated stage plan parameters from the admitted or candidate plan.
    pub plan_params: SignatureStagePlanParams,
    /// Collaborator dependency set wired for the selected member (`RandomSource` for hedged PQ/composite schemes, `None` for deterministic schemes).
    pub collaborator_set: SignatureCollaboratorSet,
}

/// Input-form, optional cross-family protocol-binding, and optional DAG key-provenance payload evaluated by [`super::accept_signature_forms`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureAcceptancePayload {
    /// Closed `Sign` or `Verify` input-slot form descriptors.
    pub input_forms: SignatureInputForms,
    /// Optional companion protocol-product form binding checked during the pre-run DAG fold.
    pub protocol_binding: Option<SignatureProtocolFormBinding>,
    /// Optional DAG key-commitment provenance bundle (`None` during pre-decode receipt checks).
    pub provenance: Option<SignatureKeyProvenance>,
}

/// Closed emitted output product form computed by [`super::accept_signature_forms`].
///
/// # Examples
///
/// ```
/// // Covers: CR-03, BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS
/// // Contract: SignatureInputForms::operation and SignatureEmittedOutputForm projections map Sign/DigitalSignature and Verify/VerificationReceipt variants to their operation, scheme_id, and output_inheritance.
/// // Arrange: Sign and Verify SignatureInputForms alongside DigitalSignature and VerificationReceipt SignatureEmittedOutputForm values.
/// // Act: evaluate operation(), scheme_id(), and output_inheritance() on each variant.
/// // Assert: Sign and DigitalSignature report SignatureOperationKind::Sign, Verify and VerificationReceipt report SignatureOperationKind::Verify, and scheme IDs and inheritance tables match.
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::acceptance::{
///     SignatureEmittedOutputForm, SignatureInputForms, SignatureSignInputForms,
///     SignatureSigningCustodyForm, SignatureVerifyInputForms,
/// };
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureInheritedProperty, SignatureInputSlot,
///     SignatureMessageFormDescriptor, SignatureOperationKind, SignatureOutputFormInheritance,
///     SignatureSlotInheritance, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
///     VerifyingKeyFormDescriptor,
/// };
///
/// // Arrange
/// const EXPECTED_SIGN_FIELDS: [SignatureSlotInheritance; 5] = [
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::SchemeId,
///         source_slot: SignatureInputSlot::SigningKey,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::UsageIsolation,
///         source_slot: SignatureInputSlot::SigningKey,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::SignerKeyCommitment,
///         source_slot: SignatureInputSlot::SigningKey,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::LayerRole,
///         source_slot: SignatureInputSlot::MessageTranscript,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::ContextPolicy,
///         source_slot: SignatureInputSlot::MessageTranscript,
///     },
/// ];
/// const EXPECTED_VERIFY_FIELDS: [SignatureSlotInheritance; 5] = [
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::SchemeId,
///         source_slot: SignatureInputSlot::VerifyingKey,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::VerifiedKeyCommitment,
///         source_slot: SignatureInputSlot::VerifyingKey,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::LayerRole,
///         source_slot: SignatureInputSlot::MessageTranscript,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::ContextPolicy,
///         source_slot: SignatureInputSlot::MessageTranscript,
///     },
///     SignatureSlotInheritance {
///         property: SignatureInheritedProperty::ReplayBinding,
///         source_slot: SignatureInputSlot::MessageTranscript,
///     },
/// ];
/// let sign_input = SignatureInputForms::Sign(SignatureSignInputForms {
///     signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///     signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
///         SigningKeyFormDescriptor::Ed25519IdentitySeed,
///     ),
///     message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
/// });
/// let verify_input = SignatureInputForms::Verify(SignatureVerifyInputForms {
///     verifying_key_form: VerifyingKeyFormDescriptor::Secp256k1,
///     message_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
///     signature_form: DigitalSignatureFormDescriptor::Secp256k1,
/// });
/// let emitted_sig =
///     SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519);
/// let emitted_ver = SignatureEmittedOutputForm::VerificationReceipt(
///     SignatureVerificationFormDescriptor::Secp256k1,
/// );
///
/// // Act
/// let sign_op = sign_input.operation();
/// let verify_op = verify_input.operation();
///
/// // Assert
/// assert_eq!(sign_op, SignatureOperationKind::Sign);
/// assert_eq!(verify_op, SignatureOperationKind::Verify);
/// assert_eq!(emitted_sig.operation(), SignatureOperationKind::Sign);
/// assert_eq!(emitted_sig.scheme_id(), SignatureSchemeId::Ed25519);
/// assert_eq!(
///     emitted_sig.output_inheritance(),
///     SignatureOutputFormInheritance {
///         operation: SignatureOperationKind::Sign,
///         inherited_fields: &EXPECTED_SIGN_FIELDS,
///     }
/// );
/// assert_eq!(emitted_ver.operation(), SignatureOperationKind::Verify);
/// assert_eq!(emitted_ver.scheme_id(), SignatureSchemeId::Secp256k1);
/// assert_eq!(
///     emitted_ver.output_inheritance(),
///     SignatureOutputFormInheritance {
///         operation: SignatureOperationKind::Verify,
///         inherited_fields: &EXPECTED_VERIFY_FIELDS,
///     }
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureEmittedOutputForm {
    /// Emitted [`DigitalSignatureFormDescriptor`] for `SignatureOperationKind::Sign`.
    DigitalSignature(DigitalSignatureFormDescriptor),
    /// Emitted [`SignatureVerificationFormDescriptor`] for `SignatureOperationKind::Verify`.
    VerificationReceipt(SignatureVerificationFormDescriptor),
}

/// Direct accepted-forms output record computed from declarations and plan parameters alone by [`super::accept_signature_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureAcceptedForms {
    /// Admitted concrete member identifier.
    pub member_identifier: SignatureIdentifier,
    /// Admitted cryptographic signature scheme identifier.
    pub scheme_id: SignatureSchemeId,
    /// Admitted collaborator dependency set (`RandomSource` or `None`).
    pub collaborator_set: SignatureCollaboratorSet,
    /// Admitted single-scheme vs composite-exclusive key-usage isolation mode (`S40`).
    pub key_usage_isolation: SignatureKeyUsageIsolation,
    /// Admitted signature layer role (`CR-03`, `X33`).
    pub layer_role: SignatureLayerRole,
    /// Admitted domain-context policy (`CR-03`).
    pub context_policy: SignatureContextPolicy,
    /// Admitted declared domain-context byte-width sub-interval.
    pub declared_context_bounds: SignatureByteWidthBounds,
    /// Admitted explicit replay-keying mode (`X33`).
    pub required_replay_mode: Option<ReplayKeyingModeIdentifier>,
    /// Computed emitted output product form (`DigitalSignature` or `VerificationReceipt`).
    pub emitted_form: SignatureEmittedOutputForm,
    /// Computed static output form-inheritance table.
    pub output_inheritance: SignatureOutputFormInheritance,
}

/// Uniquely owned thread-safe pre-run composition refusal separate from `SignatureError` (`CR-03`, `S40`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureCompositionRefusal {
    /// Wired collaborator bundle disagrees with the selected member declaration (`CR-03`, `S40`).
    CollaboratorSetMismatch {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Selected member's cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
        /// Collaborator set required by the member declaration.
        expected_set: SignatureCollaboratorSet,
        /// Collaborator set supplied in stage acceptance parameters.
        actual_set: SignatureCollaboratorSet,
    },
    /// Input-form operation disagrees with the planned stage operation (`CR-03`).
    OperationMismatch {
        /// Planned operation on [`SignatureStagePlanParams`].
        planned_operation: SignatureOperationKind,
        /// Operation implied by [`SignatureInputForms`].
        actual_operation: SignatureOperationKind,
    },
    /// Non-`ML-DSA-87` scheme (including `Secp256k1`) requested post-quantum rotation or migration authority (`X33`).
    PqRotationAndMigrationAuthorityDenied {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Selected member's scheme lacking rotation or migration authority.
        scheme_id: SignatureSchemeId,
        /// Rotation and migration layer role (`PqAnchorRotationAndMigration`).
        layer_role: SignatureLayerRole,
    },
    /// Selected scheme holds zero signing or verifying authority on the planned layer (`CR-03`, `S40`, `X33`).
    SchemeDisallowedForLayer {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Disallowed cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
        /// Planned signature layer role.
        layer_role: SignatureLayerRole,
    },
    /// Planned domain-context policy is disallowed for `(layer_role, scheme_id)` (`CR-03`).
    ContextPolicyDisallowedForLayerAndScheme {
        /// Selected member's cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
        /// Planned signature layer role.
        layer_role: SignatureLayerRole,
        /// Disallowed domain-context policy.
        context_policy: SignatureContextPolicy,
    },
    /// `Sign` key descriptor disagrees with the selected member on scheme or `S40` key-usage isolation.
    SigningKeySchemeOrIsolationMismatch {
        /// Declared cryptographic signature scheme.
        expected_scheme: SignatureSchemeId,
        /// Signing-key form's cryptographic signature scheme.
        actual_scheme: SignatureSchemeId,
        /// Declared key-usage isolation mode.
        expected_isolation: SignatureKeyUsageIsolation,
        /// Signing-key form's key-usage isolation mode.
        actual_isolation: SignatureKeyUsageIsolation,
    },
    /// `Sign` key descriptor's `SecretMaterialKind` disagrees with the planned layer's secret-material isolation (`CR-03`, `X33`).
    SigningKeyMaterialKindMismatch {
        /// Planned signature layer role.
        layer_role: SignatureLayerRole,
        /// Required secret material kind (`PostQuantumAnchorKey` or `IdentitySigningKey`).
        expected_kind: SecretMaterialKind,
        /// Actual secret material kind on `signing_key_form`.
        actual_kind: SecretMaterialKind,
    },
    /// `Sign` key form descriptor is excluded from the member declaration's `accepted_signing_key_forms` (`CR-03`).
    UnacceptedSigningKeyForm {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Unaccepted signing-key form descriptor.
        form_descriptor: SigningKeyFormDescriptor,
    },
    /// Memory-only secret custody was supplied on the signing-key slot (`CR-03`).
    MemoryOnlySigningCustodyForbidden {
        /// Refused memory-only secret custody class.
        custody_class: SecretCustodyClass,
    },
    /// Scoped credential-KEM single-use wrapper (`AssetScope` or `EntitlementScope`) was supplied on the signing-key slot (`CR-03`).
    InvalidSingleUseSigningScope {
        /// Refused non-`Unscoped` single-use scope.
        actual_scope: SingleUseScope,
    },
    /// Non-secret `Public` single-use wrapper was supplied on the secret signing-key slot (`CR-03`).
    InvalidSingleUseSigningPayloadKind {
        /// Refused non-`Secret` single-use payload kind.
        actual_kind: SingleUsePayloadKind,
    },
    /// Wrapper custody form descriptor disagrees with `signing_key_form`'s secret or single-use descriptor (`CR-03`).
    SigningCustodyDescriptorMismatch {
        /// Signing-key form descriptor.
        signing_key_form: SigningKeyFormDescriptor,
        /// Discrepant signing custody form descriptor.
        actual_custody_form: SignatureSigningCustodyForm,
    },
    /// `Verify` verifying-key form descriptor is excluded from `accepted_verifying_key_forms` (`CR-03`, `S40`).
    UnacceptedVerifyingKeyForm {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Declared cryptographic signature scheme.
        expected_scheme: SignatureSchemeId,
        /// Unaccepted verifying-key form descriptor.
        form_descriptor: VerifyingKeyFormDescriptor,
    },
    /// `Verify` digital-signature form descriptor is unaccepted or disagrees with `VerifyingKey` on scheme, isolation, or width (`CR-03`, `S40`).
    UnacceptedDigitalSignatureForm {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Declared cryptographic signature scheme.
        expected_scheme: SignatureSchemeId,
        /// Declared key-usage isolation mode.
        expected_isolation: SignatureKeyUsageIsolation,
        /// Unaccepted digital-signature form descriptor.
        form_descriptor: DigitalSignatureFormDescriptor,
    },
    /// `MessageTranscript` form disagrees with planned stage layer role, context policy, or explicit replay-keying mode (`CR-03`, `X33`).
    MessageLayerOrContextMismatch {
        /// Planned stage layer role.
        planned_layer_role: SignatureLayerRole,
        /// Message form's layer role.
        message_layer_role: SignatureLayerRole,
        /// Planned stage domain-context policy.
        planned_context_policy: SignatureContextPolicy,
        /// Message form's domain-context policy.
        message_context_policy: SignatureContextPolicy,
        /// Planned stage explicit replay-keying mode.
        planned_replay_mode: Option<ReplayKeyingModeIdentifier>,
        /// Message form's explicit replay-keying mode.
        message_replay_mode: Option<ReplayKeyingModeIdentifier>,
    },
    /// `MessageTranscript` form descriptor is excluded from `accepted_message_forms` or disallows the scheme (`CR-03`, `X33`).
    UnacceptedMessageForm {
        /// Selected member identifier.
        member_identifier: SignatureIdentifier,
        /// Unaccepted message-transcript form descriptor.
        form_descriptor: SignatureMessageFormDescriptor,
    },
    /// Optional companion protocol-product form binding conflicts with `(layer_role, scheme_id)` (`CR-03`, `X33`).
    IncompatibleProtocolFormBinding {
        /// Planned signature layer role.
        layer_role: SignatureLayerRole,
        /// Selected member's cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
        /// Incompatible companion protocol form binding.
        binding: SignatureProtocolFormBinding,
    },
    /// DAG key-commitment provenance contains an all-zero `64`-byte commitment.
    ZeroProvenanceCommitment,
    /// DAG peer-commitment set exceeds `MAX_DECLARED_COMPONENT_EXCLUSIONS` (`64`, `S40`).
    TooManyProvenanceCommitments {
        /// Observed peer-commitment set length.
        actual_count: usize,
        /// Maximum admitted peer-commitment set length (`64`).
        max_count: usize,
    },
    /// `Sign` provenance carries a signature signer commitment, or `Verify` signer commitment disagrees with `active_key_commitment` (`CR-03`).
    ProvenanceSignerCommitmentMismatch {
        /// Planned stage operation (`Sign` or `Verify`).
        operation: SignatureOperationKind,
    },
    /// Composite stage provenance lacks its `(mldsa_component_commitment, p384_component_commitment)` pair (`S40`).
    MissingCompositeComponentProvenance {
        /// Composite signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Standalone single-scheme stage provenance unexpectedly carries composite component commitments (`S40`).
    UnexpectedCompositeComponentProvenance {
        /// Standalone signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Composite stage outer commitment and its `ML-DSA` / `P-384` component commitments collide internally (`S40`).
    DuplicateCompositeComponentProvenance {
        /// Composite signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Bidirectional `RFC 10073` `.49`/`.46` `P-384` composite component-key reuse detected across standalone or peer-composite stages (`S40`).
    CompositeComponentKeyReuseForbidden {
        /// Selected member's cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
        /// Selected member's key-usage isolation mode.
        isolation: SignatureKeyUsageIsolation,
    },
}

/// Direct two-arm return type for [`super::accept_signature_forms`] without a per-function return wrapper.
pub type SignatureAcceptanceReturn = Result<SignatureAcceptedForms, SignatureCompositionRefusal>;

/// Function-pointer signature for [`super::accept_signature_forms`].
pub type AcceptSignatureFormsFn = fn(
    &SignatureAcceptanceDeps,
    SignatureAcceptanceParams,
    SignatureAcceptancePayload,
) -> SignatureAcceptanceReturn;
