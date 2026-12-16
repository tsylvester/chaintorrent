//! Four-slot acceptance input/return types, function alias, and secret-free [`EnvelopeCompositionRefusal`] error surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms,
    EnvelopeInputSlot, EnvelopeMemberDeclaration, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, PairwiseHpkeKemId,
};

/// Fieldless collaborator struct preserving the standalone four-slot signature on [`super::accept_envelope`] while holding zero unused handles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeAcceptanceDeps;

/// Stage parameters supplied to [`super::accept_envelope`], pairing a validated [`EnvelopeMemberDeclaration`] with [`EnvelopeStagePlanParams`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeAcceptanceParams {
    /// Selected concrete member's validated static declaration.
    pub declaration: EnvelopeMemberDeclaration,
    /// Stage plan parameters fixed ahead of DAG execution.
    pub plan_params: EnvelopeStagePlanParams,
}

/// Input-slot form-descriptor payload evaluated by [`super::accept_envelope`] without reading runtime payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeAcceptancePayload {
    /// Closed upstream-emitted or receipt-inspected input slot form descriptors.
    pub input_forms: EnvelopeInputForms,
}

/// Direct two-arm family acceptance return type returning computed [`EnvelopeOutputForms`] or [`EnvelopeCompositionRefusal`] with zero per-function wrapper.
pub type EnvelopeAcceptanceReturn = Result<EnvelopeOutputForms, EnvelopeCompositionRefusal>;

/// Standalone four-slot function-pointer signature for [`super::accept_envelope`].
pub type EnvelopeAcceptanceFn = fn(
    &EnvelopeAcceptanceDeps,
    EnvelopeAcceptanceParams,
    EnvelopeAcceptancePayload,
) -> EnvelopeAcceptanceReturn;

pub(super) type InternalAcceptanceCheckReturn = Result<(), EnvelopeCompositionRefusal>;

/// Uniquely owned secret-free thread-safe composition-refusal error returned by [`super::accept_envelope`] prior to member construction or receipt decoding.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-08, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: EnvelopeCompositionRefusal formats secret-free diagnostics using canonical identifier and form-descriptor name() spellings and returns None from std::error::Error::source.
/// // Arrange: ClassicalSignerCommitmentOnPostQuantumChain refusal for MlweCat5 on ChainPq with LaunchStageHandshake.
/// // Act: render the refusal via Display and query std::error::Error::source.
/// // Assert: rendered text contains canonical spellings "mlwe_cat5", "generate_keys", "pq", and "handshake_key_commitment_launch_stage", and source() is None.
/// use std::error::Error;
/// use envelope_port::acceptance::EnvelopeCompositionRefusal;
/// use envelope_port::declaration::{
///     EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeOperation,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
///
/// // Arrange
/// let refusal = EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
///     member: EnvelopeIdentifier::MlweCat5,
///     operation: EnvelopeOperation::GenerateKeys,
///     relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     attempted_signer_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
/// };
///
/// // Act
/// let message = refusal.to_string();
/// let source_is_none = refusal.source().is_none();
///
/// // Assert
/// assert!(message.contains("mlwe_cat5"));
/// assert!(message.contains("generate_keys"));
/// assert!(message.contains("pq"));
/// assert!(message.contains("handshake_key_commitment_launch_stage"));
/// assert!(source_is_none);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeCompositionRefusal {
    /// Selected member's [`EnvelopeChannelRole`] disagreed with [`EnvelopeStagePlanParams::channel_role`].
    ChannelRoleMismatch {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Channel role declared by `member`.
        declared_role: EnvelopeChannelRole,
        /// Channel role attempted by the stage plan parameters.
        attempted_role: EnvelopeChannelRole,
    },
    /// `(EnvelopeChannelRole, EnvelopeOperation)` pairing diverged between [`EnvelopeStagePlanParams`] and [`EnvelopeInputForms`].
    StageBundleDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Channel role selected by `plan_params`.
        plan_role: EnvelopeChannelRole,
        /// Operation selected by `plan_params`.
        plan_operation: EnvelopeOperation,
        /// Channel role carried by `input_forms`.
        input_role: EnvelopeChannelRole,
        /// Operation carried by `input_forms`.
        input_operation: EnvelopeOperation,
    },
    /// Stage [`SuiteChainFormsIdentifier`] profile is excluded by [`EnvelopeMemberDeclaration::admitted_chain_forms`].
    DisallowedChainForms {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Operation under evaluation (`GenerateKeys` or `VerifyPop`).
        operation: EnvelopeOperation,
        /// Refused chain-forms profile.
        attempted_chain_forms: SuiteChainFormsIdentifier,
    },
    /// Classical-inclusive [`HandshakeKeyCommitmentFormDescriptor`] was paired with post-quantum [`SuiteChainFormsIdentifier::ChainPq`].
    ClassicalSignerCommitmentOnPostQuantumChain {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Operation under evaluation (`GenerateKeys` or `VerifyPop`).
        operation: EnvelopeOperation,
        /// Violated cross-slot relation (`ChainFormsMatchesPrincipalAndHandshake`).
        relation: EnvelopeCrossSlotRelation,
        /// Post-quantum chain-forms profile (`ChainPq`).
        chain_forms: SuiteChainFormsIdentifier,
        /// Refused classical-inclusive signer commitment form.
        attempted_signer_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// `Q17g` [`PairwiseHpkeKemId`] in stage plan parameters disagreed with [`EnvelopeMemberDeclaration::pairwise_hpke_kem_id`].
    PairwiseKemCodePointDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Pairwise operation under evaluation.
        operation: EnvelopeOperation,
        /// `Q17g` `HPKE` KEM code point declared by `member`.
        declared_kem_id: Option<PairwiseHpkeKemId>,
        /// Mismatched `Q17g` `HPKE` KEM code point requested by stage plan parameters.
        attempted_kem_id: PairwiseHpkeKemId,
    },
    /// Stage [`CredentialForm`] is not admitted by the selected member's [`EnvelopeAlgebraIdentifier`].
    IncompatibleCredentialAlgebra {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Recipient `Wrap` or `Unwrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Violated cross-slot relation (`CredentialMatchesEnvelopeAlgebra`).
        relation: EnvelopeCrossSlotRelation,
        /// Envelope algebra implemented by `member`.
        member_algebra: EnvelopeAlgebraIdentifier,
        /// Incompatible bearer credential form requested by stage plan parameters.
        attempted_credential_form: CredentialForm,
    },
    /// Stage [`SingleUseCommitMode`] is disallowed by `member` or by the target credential/pairwise [`SingleUseScope`].
    DisallowedWrapCommitMode {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `Wrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Violated cross-slot relation (`WrapCoinsMatchesEnvelopeAndCommitMode`).
        relation: EnvelopeCrossSlotRelation,
        /// Single-use wrap-coins scope (`AssetScope`, `EntitlementScope`, or `Unscoped`).
        wrap_coins_scope: SingleUseScope,
        /// Disallowed single-use consumption commit mode.
        attempted_commit_mode: SingleUseCommitMode,
    },
    /// `KeyGenerationSeed` input slot carried a [`SecretMaterialKind`] outside `[DerivedKeyMaterial, EntropyDraw]`.
    DisallowedSeedMaterialKind {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `GenerateKeys` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`KeyGenerationSeed`).
        slot: EnvelopeInputSlot,
        /// Disallowed secret material classification (including `HolderSeed`).
        attempted_material_kind: SecretMaterialKind,
    },
    /// `KeyGenerationSeed` input slot declared a byte length outside `min_bytes..=max_bytes` (`32..=64`).
    SeedByteLengthOutOfBounds {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `GenerateKeys` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`KeyGenerationSeed`).
        slot: EnvelopeInputSlot,
        /// Inclusive minimum admitted seed byte length (`32`).
        min_bytes: usize,
        /// Inclusive maximum admitted seed byte length (`64`).
        max_bytes: usize,
        /// Out-of-bounds declared seed byte length.
        attempted_bytes: usize,
    },
    /// `RecipientPrincipal` input slot form disagreed with `chain_forms.principal_form()`.
    PrincipalFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Operation under evaluation (`GenerateKeys` or `VerifyPop`).
        operation: EnvelopeOperation,
        /// Refused input slot (`RecipientPrincipal`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`ChainFormsMatchesPrincipalAndHandshake`).
        relation: EnvelopeCrossSlotRelation,
        /// Stage chain-forms profile governing principal form expectations.
        chain_forms: SuiteChainFormsIdentifier,
        /// Principal form required by `chain_forms`.
        expected_form: PrincipalIdFormDescriptor,
        /// Mismatched principal form supplied on `RecipientPrincipal`.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// `SignerKeyCommitment` input slot form disagreed with `plan.signer_commitment_form`.
    SignerKeyCommitmentFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Operation under evaluation (`GenerateKeys` or `VerifyPop`).
        operation: EnvelopeOperation,
        /// Refused input slot (`SignerKeyCommitment`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`ChainFormsMatchesPrincipalAndHandshake`).
        relation: EnvelopeCrossSlotRelation,
        /// Handshake signer commitment form declared in stage plan parameters.
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Mismatched handshake signer commitment form supplied on `SignerKeyCommitment`.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// `RecipientSecretKey` input slot form disagreed with [`EnvelopeMemberDeclaration::secret_key_form`].
    SecretKeyFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `Unwrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`RecipientSecretKey`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`SecretKeyMatchesMemberAlgebra`).
        relation: EnvelopeCrossSlotRelation,
        /// Secret-key form required by `member`.
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Mismatched secret-key form supplied on `RecipientSecretKey`.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// `RecipientPublicKey` input slot form disagreed with [`EnvelopeMemberDeclaration::public_key_form`].
    PublicKeyFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `VerifyPop`, `Wrap`, or `Unwrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`RecipientPublicKey`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`PublicKeyMatchesMemberAlgebra`).
        relation: EnvelopeCrossSlotRelation,
        /// Public-key form required by `member`.
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Mismatched public-key form supplied on `RecipientPublicKey`.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// `PopStatement` input slot form disagreed with [`EnvelopeMemberDeclaration::pop_statement_form`].
    PopStatementFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `VerifyPop` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`PopStatement`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`PopMatchesPublicKeyAndCommitments`).
        relation: EnvelopeCrossSlotRelation,
        /// PoP statement form required by `member`.
        expected_form: PopStatementFormDescriptor,
        /// Mismatched PoP statement form supplied on `PopStatement`.
        actual_form: PopStatementFormDescriptor,
    },
    /// `Q17g` pairwise `RootPqAnchor` or `ReaderPqAnchor` input slot carried [`PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`] instead of `InitialMlDsa87Anchor`.
    NonInitialPairwisePqAnchor {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Pairwise operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused anchor slot (`RootPqAnchor` or `ReaderPqAnchor`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`PairwiseAnchorsRequireInitialMlDsa87`).
        relation: EnvelopeCrossSlotRelation,
        /// Refused non-initial post-quantum anchor form descriptor.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// `CredentialPayload` input slot form disagreed with `CredentialProductFormDescriptor::from_credential_form(plan.credential_form)`.
    CredentialPayloadFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Recipient `Wrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`CredentialPayload`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`CredentialMatchesEnvelopeAlgebra`).
        relation: EnvelopeCrossSlotRelation,
        /// Expected credential product form descriptor for `plan.credential_form`.
        expected_form: CredentialProductFormDescriptor,
        /// Mismatched credential product form descriptor supplied on `CredentialPayload`.
        actual_form: CredentialProductFormDescriptor,
    },
    /// `PairwiseSecretsPayload` input slot carried a [`SecretMaterialKind`] other than `RecipientEnvelopeSecret`.
    DisallowedPairwiseSecretsMaterialKind {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Pairwise `Wrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`PairwiseSecretsPayload`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`PairwiseSecretsRequireRecipientEnvelopeMaterial`).
        relation: EnvelopeCrossSlotRelation,
        /// Required secret material classification (`RecipientEnvelopeSecret`).
        expected_material_kind: SecretMaterialKind,
        /// Disallowed secret material classification (including `HolderSeed`).
        attempted_material_kind: SecretMaterialKind,
    },
    /// `PairwiseSecretsPayload` declared a plaintext byte length outside `16..=262_128` (`32..=262_144` tag-inclusive).
    PairwiseSecretsByteLengthOutOfBounds {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// Pairwise `Wrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`PairwiseSecretsPayload`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`PairwiseSecretsRequireRecipientEnvelopeMaterial`).
        relation: EnvelopeCrossSlotRelation,
        /// Inclusive minimum admitted plaintext byte length (`16`).
        min_bytes: usize,
        /// Inclusive maximum admitted plaintext byte length (`262_128`).
        max_bytes: usize,
        /// Out-of-bounds declared plaintext byte length.
        attempted_bytes: usize,
    },
    /// Single-use `WrapCoins` input slot form disagreed with the target envelope form without consuming any runtime wrapper.
    WrapCoinsFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `Wrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused single-use input slot (`WrapCoins`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`WrapCoinsMatchesEnvelopeAndCommitMode`).
        relation: EnvelopeCrossSlotRelation,
        /// Expected wrap-coins form descriptor for the target envelope form.
        expected_form: WrapCoinsFormDescriptor,
        /// Mismatched wrap-coins form descriptor supplied on `WrapCoins`.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// `WrappedEnvelope` input slot form disagreed with the expected recipient or pairwise envelope form.
    WrappedEnvelopeFormDisagreement {
        /// Selected `envelope-port` member identifier.
        member: EnvelopeIdentifier,
        /// `Unwrap` operation under evaluation.
        operation: EnvelopeOperation,
        /// Refused input slot (`WrappedEnvelope`).
        slot: EnvelopeInputSlot,
        /// Violated cross-slot relation (`UnwrapOutputInheritsEnvelopeForm`).
        relation: EnvelopeCrossSlotRelation,
        /// Expected envelope product form descriptor.
        expected_form: EnvelopeProductFormDescriptor,
        /// Mismatched envelope product form descriptor supplied on `WrappedEnvelope`.
        actual_form: EnvelopeProductFormDescriptor,
    },
}
