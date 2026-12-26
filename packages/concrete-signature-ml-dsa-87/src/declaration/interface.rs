//! Public constants, closed per-operation entropy demand sum, infallible constructor parameter structs, and static `ML-DSA-87` member declaration for [`super`] (`CR-03`).

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::declaration::{
    EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInputForms, EntropyOutputForms,
    EntropyPlanParams, EntropyRequestFormDescriptor,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};
use signature_port::declaration::{
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MAX_SIGNATURE_MESSAGE_BYTES,
    MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, MIN_SIGNATURE_MESSAGE_BYTES,
    ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES, ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureCollaboratorSet,
    SignatureEffectProfile, SignatureKeyUsageIsolation, SignatureMemberDeclaration,
};

use crate::settings::MlDsa87Settings;

/// Fixed cryptographic signature-scheme identifier (`SignatureSchemeId::MlDsa87`) for Category 5 `FIPS 204` `ML-DSA-87` (`CR-03`).
pub const ML_DSA_87_SCHEME_ID: SignatureSchemeId = SignatureSchemeId::MlDsa87;

/// Big-endian `u16` wire code (`0x0001_u16`) for [`ML_DSA_87_SCHEME_ID`] (`CR-03`).
pub const ML_DSA_87_SCHEME_WIRE_CODE: u16 = SignatureSchemeId::MlDsa87.wire_code();

/// Collaborator dependency profile (`SignatureCollaboratorSet::RandomSource`) requiring injected `entropy-port` randomness for hedged `ML-DSA-87` signing (`CR-03`).
pub const ML_DSA_87_COLLABORATOR_SET: SignatureCollaboratorSet =
    SignatureCollaboratorSet::RandomSource;

/// Key-usage isolation profile (`SignatureKeyUsageIsolation::SingleSchemeIsolated`) confining `ML-DSA-87` keys strictly to `SignatureSchemeId::MlDsa87` (`CR-03`).
pub const ML_DSA_87_KEY_USAGE_ISOLATION: SignatureKeyUsageIsolation =
    SignatureKeyUsageIsolation::SingleSchemeIsolated;

/// Pure in-process transform effect profile (`SignatureEffectProfile::PureInProcessTransform`) with zero irreversible side effects (`CR-03`).
pub const ML_DSA_87_EFFECT_PROFILE: SignatureEffectProfile =
    SignatureEffectProfile::PureInProcessTransform;

/// Admitted single-use signing-material commit transition (`SingleUseCommitMode::OutputEmission`) committing single-use keys solely upon signature output emission (`CR-03`).
pub const ML_DSA_87_SINGLE_USE_COMMIT_MODE: SingleUseCommitMode =
    SingleUseCommitMode::OutputEmission;

/// Fixed inner `entropy-port` member selection (`EntropyIdentifier::Os`) supplying hedged signing randomness (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os;

/// Exact `FIPS 204` Algorithm 2 hedged signing randomness (`rnd`) draw byte length (`32`, `CR-03`).
pub const ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES: usize = 32;

/// Fixed `32`-byte inner [`EntropyPlanParams`] governing hedged `ML-DSA-87` signing draws (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS: EntropyPlanParams = EntropyPlanParams {
    draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
};

/// Fixed `32`-byte inner [`EntropyRequestFormDescriptor`] (`FreshDraw { draw_byte_length: 32 }`) for hedged signing (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_REQUEST_FORM: EntropyRequestFormDescriptor =
    EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    };

/// Projected inner [`EntropyInputForms`] expected by `ML-DSA-87` signing (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_INPUT_FORMS: EntropyInputForms = EntropyInputForms {
    request: ML_DSA_87_INNER_ENTROPY_REQUEST_FORM,
};

/// Fixed `32`-byte inner [`EntropyDrawFormDescriptor`] (`SecretRandomBytes { draw_byte_length: 32 }`) for hedged signing (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_DRAW_FORM: EntropyDrawFormDescriptor =
    EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    };

/// Projected inner [`EntropyOutputForms`] expected from `entropy-port` during `ML-DSA-87` signing (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS: EntropyOutputForms = EntropyOutputForms {
    random_bytes: ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
};

/// Fixed `32`-byte memory-only [`SecretFormDescriptor`] (`EntropyDraw { declared_byte_length: 32 }`) governing hedged `rnd` draws (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_SECRET_FORM: SecretFormDescriptor =
    SecretFormDescriptor::EntropyDraw {
        declared_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    };

/// Canonical `FIPS 204` `ML-DSA-87` `ξ` seed signing-key byte width (`32`, `CR-03`).
pub const ML_DSA_87_SEED_SIGNING_KEY_BYTES: usize = ML_DSA_SEED_SIGNING_KEY_BYTES;

/// Canonical `FIPS 204` Category 5 `ML-DSA-87` expanded signing-key (`sk`) byte width (`4_896`, `CR-03`).
pub const ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES: usize = ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES;

/// Canonical `FIPS 204` Category 5 `ML-DSA-87` public verifying-key (`pk`) byte width (`2_592`, `CR-03`).
pub const ML_DSA_87_VERIFYING_KEY_BYTES: usize = ML_DSA_87_PUBLIC_KEY_BYTES;

/// Canonical `FIPS 204` Category 5 `ML-DSA-87` signature byte width (`4_627`, `CR-03`).
pub const ML_DSA_87_SIGNATURE_BYTE_LENGTH: usize = ML_DSA_87_SIGNATURE_BYTES;

/// Canonical `bytes64` key-commitment digest byte width (`64`, framed under `KEY_COMMITMENT_DOMAIN_TAG` `b"CT-KEY-COMMIT-V1"`, `CR-03`).
pub const ML_DSA_87_KEY_COMMITMENT_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Empty domain-separation context byte width (`0`), admitted exclusively on external-standard `W3C CID v1.0` / `RFC 9964` profiles (`CR-03`).
pub const ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES: usize = 0;

/// Inclusive minimum non-empty domain-separation context byte width (`1`, `CR-03`).
pub const ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES: usize = MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES;

/// Inclusive maximum domain-separation context byte width (`255`, exact `FIPS 204` single-octet `|ctx|` ceiling, `CR-03`).
pub const ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES: usize = MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES;

/// Mandatory `FIPS 204` `ML-DSA-87` signing context (`b"chaintorrent.claim-voucher.v1"`) for claim-voucher attestations (`CR-03`).
pub const ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT: &[u8] = CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT;

/// Inclusive minimum unsigned message-transcript byte width (`1`, `CR-03`).
pub const ML_DSA_87_MIN_MESSAGE_BYTES: usize = MIN_SIGNATURE_MESSAGE_BYTES;

/// Inclusive maximum unsigned message-transcript byte width (`2_097_152`, `2 MiB`, `CR-03`).
pub const ML_DSA_87_MAX_MESSAGE_BYTES: usize = MAX_SIGNATURE_MESSAGE_BYTES;

/// Closed per-operation inner `entropy-port` demand distinguishing deterministic verification from `32`-byte hedged signing (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-OPERATION-ENTROPY-SIGN-HEDGED, BRANCH-OPERATION-ENTROPY-VERIFY-DETERMINISTIC, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// // Contract: operation_entropy_requirement selects DeterministicVerification for Verify and 32-byte EntropyIdentifier::Os HedgedRandomnessDraw for Sign, with DeterministicVerification ordered strictly before HedgedRandomnessDraw.
/// // Arrange: MlDsa87Declaration::new over MlDsa87DeclarationParams {}.
/// // Act: evaluate operation_entropy_requirement for SignatureOperationKind::Verify and SignatureOperationKind::Sign.
/// // Assert: Verify returns DeterministicVerification, Sign returns HedgedRandomnessDraw over 32-byte Os forms, and DeterministicVerification < HedgedRandomnessDraw holds.
/// use concrete_signature_ml_dsa_87::declaration::{
///     ML_DSA_87_INNER_ENTROPY_INPUT_FORMS, ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
///     ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS, ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
///     MlDsa87Declaration, MlDsa87DeclarationParams, MlDsa87OperationEntropyRequirement,
/// };
/// use entropy_port::declaration::EntropyIdentifier;
/// use signature_port::declaration::SignatureOperationKind;
///
/// // Arrange
/// let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
///
/// // Act
/// let verify_demand = declaration.operation_entropy_requirement(SignatureOperationKind::Verify);
/// let sign_demand = declaration.operation_entropy_requirement(SignatureOperationKind::Sign);
///
/// // Assert
/// assert_eq!(
///     verify_demand,
///     MlDsa87OperationEntropyRequirement::DeterministicVerification,
/// );
/// assert_eq!(
///     sign_demand,
///     MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
///         inner_identifier: EntropyIdentifier::Os,
///         plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
///         expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
///         expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
///         secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
///     },
/// );
/// assert!(verify_demand < sign_demand);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87OperationEntropyRequirement {
    /// `FIPS 204` Algorithm 3 verification executes deterministically with zero inner `entropy-port` calls.
    DeterministicVerification,
    /// `FIPS 204` Algorithm 2 signing draws `32` memory-only random bytes (`rnd`) from the fixed inner `EntropyIdentifier::Os` selection.
    HedgedRandomnessDraw {
        /// Fixed inner `entropy-port` member selection (`EntropyIdentifier::Os`).
        inner_identifier: EntropyIdentifier,
        /// Fixed `32`-byte inner entropy stage plan parameters.
        plan_params: EntropyPlanParams,
        /// Expected `32`-byte `FreshDraw` inner entropy input slot forms.
        expected_input_forms: EntropyInputForms,
        /// Expected `32`-byte `SecretRandomBytes` inner entropy output slot forms.
        expected_output_forms: EntropyOutputForms,
        /// Expected `32`-byte memory-only `SecretFormDescriptor::EntropyDraw` form.
        secret_form: SecretFormDescriptor,
    },
}

/// Fieldless pre-fold constructor parameters for [`MlDsa87Declaration::new`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87DeclarationParams {}

/// Post-intake constructor parameters for [`MlDsa87Declaration::from_settings`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87DeclarationFromSettingsParams {
    /// Admitted zero-setting operational `ML-DSA-87` settings value.
    pub settings: MlDsa87Settings,
}

/// Owned static member declaration for Category 5 `FIPS 204` `ML-DSA-87` (`SignatureIdentifier::MlDsa87`, `CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-DECLARATION-CONSTRUCT-AND-FAMILY-PROJECTION@v2, BRANCH-DECLARATION-STATIC-METADATA-AND-FORMS, BRANCH-HOLDER-ENTROPY-DRAW-BOUNDS, BRANCH-SCOPE-INNER-ENTROPY-ADMITTED, BRANCH-CONTEXT-BOUNDS-REQUIRED-NON-EMPTY, BRANCH-CONTEXT-BOUNDS-EMPTY-EXTERNAL-STANDARD, BRANCH-SINGLE-USE-COMMIT-MODE-OUTPUT-EMISSION, BRANCH-COMMITMENT-PREIMAGE-VALID, BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING
/// // Contract: MlDsa87Declaration::new exposes Category 5 ML-DSA-87 static metadata without address derivation or key recovery, narrows enclosing inner entropy declarations strictly to 32..=32 bytes, projects 1..=255 and 0..=0 context bounds, admits OutputEmission, frames 2,614-byte commitment preimages, and maps chain intent and voucher forms.
/// // Arrange: MlDsa87DeclarationParams {}, a 1..=4,096 Os EntropyDeclaration, and a 2,592-byte public key.
/// // Act: construct MlDsa87Declaration::new, scope the inner entropy declaration, query context bounds and commit-mode admission, frame the verifying-key commitment preimage, and project EvmEip712 and PqPureMlDsa87 forms.
/// // Assert: accepted_signing_key_forms has length 4, scheme_wire_code is 0x0001, PQ authority is true, address derivation and recovery are false, holder_bounds and scoped entropy bounds equal 32..=32, context bounds equal 1..=255 and 0..=0, OutputEmission is admitted, preimage length is 2,614, and EvmEip712 / PqPureMlDsa87 map to BaseChainExplicitContextIntent / EvmBytes20 / ProtocolBytes64.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use concrete_signature_ml_dsa_87::declaration::{
///     ML_DSA_87_VERIFYING_KEY_BYTES, MlDsa87Declaration, MlDsa87DeclarationParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationOrigin,
///     EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
///     EntropyPostAdmissionFailureCapability, EntropySlotRelation,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
/// };
/// use signature_port::declaration::{SignatureContextPolicy, SignatureMessageFormDescriptor};
///
/// // Arrange
/// let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
/// let inner_os = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4_096,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })?;
/// let public_key = vec![0x42_u8; ML_DSA_87_VERIFYING_KEY_BYTES];
///
/// // Act
/// let holder_bounds = declaration.holder_entropy_draw_bounds()?;
/// let scoped_os = declaration.scope_inner_entropy_declaration(&inner_os)?;
/// let non_empty_ctx = declaration.context_byte_bounds(SignatureContextPolicy::RequiredNonEmpty);
/// let empty_ctx = declaration.context_byte_bounds(SignatureContextPolicy::EmptyExternalStandard);
/// let preimage = declaration.frame_verifying_key_commitment_preimage(&public_key)?;
///
/// // Assert
/// assert_eq!(declaration.family_declaration().accepted_signing_key_forms().len(), 4);
/// assert_eq!(declaration.scheme_wire_code(), 0x0001_u16);
/// assert!(declaration.has_pq_rotation_and_migration_authority());
/// assert!(!declaration.exposes_address_derivation());
/// assert!(!declaration.exposes_public_key_recovery());
/// assert_eq!(holder_bounds.min_draw_byte_length(), 32);
/// assert_eq!(holder_bounds.max_draw_byte_length(), 32);
/// assert_eq!(scoped_os.draw_bounds(), holder_bounds);
/// assert_eq!((non_empty_ctx.min_bytes(), non_empty_ctx.max_bytes()), (1, 255));
/// assert_eq!((empty_ctx.min_bytes(), empty_ctx.max_bytes()), (0, 0));
/// assert!(declaration.admits_single_use_commit_mode(SingleUseCommitMode::OutputEmission));
/// assert_eq!(preimage.len(), 2_614);
/// assert_eq!(
///     declaration.intent_message_form(SignedIntentFormDescriptor::EvmEip712),
///     SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
/// );
/// assert_eq!(
///     declaration.intent_principal_form(SignedIntentFormDescriptor::EvmEip712),
///     PrincipalIdFormDescriptor::EvmBytes20,
/// );
/// assert_eq!(
///     declaration.voucher_principal_form(ClaimVoucherFormDescriptor::PqPureMlDsa87),
///     PrincipalIdFormDescriptor::ProtocolBytes64,
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87Declaration {
    pub(super) settings: MlDsa87Settings,
    pub(super) family_declaration: SignatureMemberDeclaration,
    pub(super) inner_entropy_identifier: EntropyIdentifier,
    pub(super) inner_entropy_plan_params: EntropyPlanParams,
    pub(super) inner_entropy_input_forms: EntropyInputForms,
    pub(super) inner_entropy_output_forms: EntropyOutputForms,
    pub(super) inner_entropy_secret_form: SecretFormDescriptor,
}
