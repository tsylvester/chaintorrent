//! Public closed domain/disposition/cause/refusal/slot-form identifiers, closed receipt-form descriptor sum, family refusal details, opaque member-source cause, move-only single-use input recovery bundle, validated [`EnvelopeError`], and recovery-preserving construction failure types for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeOperation,
    PairwiseHpkeKemId,
};

/// Package-internal generic boundary admission return alias avoiding inline `Result` types in helper signatures.
pub(super) type InternalAdmissionReturn<T> = Result<T, EnvelopeErrorValidationFailure>;

/// Closed identifier naming every closed identifier domain in [`super`] for typed boundary refusals (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeErrorDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`EnvelopeDisposition`] failure-disposition set (`"disposition"`, wire code `2`).
    Disposition,
    /// Closed [`EnvelopeCauseKind`] cause-arm set (`"cause_kind"`, wire code `3`).
    CauseKind,
    /// Closed [`EnvelopeRefusalKind`] family-refusal set (`"refusal_kind"`, wire code `4`).
    RefusalKind,
    /// Closed [`EnvelopeSlotFormKind`] input-slot descriptor-domain set (`"slot_form_kind"`, wire code `5`).
    SlotFormKind,
}

/// Two-arm boundary admission return type for [`EnvelopeErrorDomain`].
pub type EnvelopeErrorDomainAdmissionReturn =
    Result<EnvelopeErrorDomain, EnvelopeErrorValidationFailure>;

/// Concrete-independent failure disposition classifying every [`EnvelopeError`] (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v3, IW-05@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// // Contract: EnvelopeDisposition maps each closed variant to its canonical snake-case spelling, admits known boundary spellings, and permits single-use input recovery solely on ValueRefusal and PreEffectFailure.
/// // Arrange: all four closed EnvelopeDisposition variants and canonical boundary string "pre_effect_failure".
/// // Act: read ValueRefusal::name(), admit "pre_effect_failure" via try_from_name, and evaluate admits_unconsumed_single_use_recovery across all four variants.
/// // Assert: ValueRefusal::name() equals "value_refusal", try_from_name returns Ok(PreEffectFailure), ValueRefusal and PreEffectFailure return true, and SettledPostEffectFailure and AmbiguousInFlightFailure return false.
/// use envelope_port::error::{EnvelopeDisposition, EnvelopeErrorValidationFailure};
///
/// // Arrange
/// let value_refusal = EnvelopeDisposition::ValueRefusal;
/// let pre_effect = EnvelopeDisposition::PreEffectFailure;
/// let settled_post = EnvelopeDisposition::SettledPostEffectFailure;
/// let ambiguous = EnvelopeDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let refusal_name = value_refusal.name();
/// let admitted = EnvelopeDisposition::try_from_name("pre_effect_failure")?;
/// let admits_flags = [
///     value_refusal.admits_unconsumed_single_use_recovery(),
///     pre_effect.admits_unconsumed_single_use_recovery(),
///     settled_post.admits_unconsumed_single_use_recovery(),
///     ambiguous.admits_unconsumed_single_use_recovery(),
/// ];
///
/// // Assert
/// assert_eq!(refusal_name, "value_refusal");
/// assert_eq!(admitted, EnvelopeDisposition::PreEffectFailure);
/// assert_eq!(admits_flags, [true, true, false, false]);
/// # Ok::<(), EnvelopeErrorValidationFailure>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeDisposition {
    /// Payload, form, or member refusal with zero irreversible side effects performed (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `3`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`EnvelopeDisposition`].
pub type EnvelopeDispositionAdmissionReturn =
    Result<EnvelopeDisposition, EnvelopeErrorValidationFailure>;

/// Closed identifier classifying [`EnvelopeErrorCause`] arms for structured instrumentation without string parsing (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeCauseKind {
    /// Concrete's typed member error carried unchanged inside [`OpaqueEnvelopeMemberSource`] (`"member_source"`, wire code `1`).
    MemberSource,
    /// Closed family-level [`EnvelopeRefusalDetail`] with zero live member error (`"family_refusal"`, wire code `2`).
    FamilyRefusal,
}

/// Two-arm boundary admission return type for [`EnvelopeCauseKind`].
pub type EnvelopeCauseKindAdmissionReturn =
    Result<EnvelopeCauseKind, EnvelopeErrorValidationFailure>;

/// Closed identifier classifying [`EnvelopeRefusalDetail`] variants for structured instrumentation (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeRefusalKind {
    /// Pre-decode receipt-form or plan-compatibility refusal (`"receipt_form_refusal"`, wire code `1`).
    ReceiptFormRefusal,
    /// Requested [`EnvelopeIdentifier`] is not registered in the caller's member map (`"unselected_identifier"`, wire code `2`).
    UnselectedIdentifier,
    /// Data-only settled failure outcome replayed from durable idempotency records (`"replayed_failure"`, wire code `3`).
    ReplayedFailure,
    /// Concurrent active idempotency lease conflict (`"live_lease_conflict"`, wire code `4`).
    LiveLeaseConflict,
    /// Retry payload fingerprint differed from the recorded idempotency key fingerprint (`"key_payload_mismatch"`, wire code `5`).
    KeyPayloadMismatch,
    /// Recorded single-use output under the idempotency key was already claimed (`"already_claimed_single_use_output"`, wire code `6`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`EnvelopeRefusalKind`].
pub type EnvelopeRefusalKindAdmissionReturn =
    Result<EnvelopeRefusalKind, EnvelopeErrorValidationFailure>;

/// Closed identifier naming every closed descriptor domain united by [`EnvelopeSlotFormDescriptor`] (`1_u8..=14_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeSlotFormKind {
    /// [`SecretFormDescriptor`] domain (`"secret"`, wire code `1`).
    Secret,
    /// [`SingleUseFormDescriptor`] domain (`"single_use"`, wire code `2`).
    SingleUse,
    /// [`SingleUseCommitMode`] domain (`"commit_mode"`, wire code `3`).
    CommitMode,
    /// [`CompatibilitySuiteIdFormDescriptor`] domain (`"compatibility_suite_id"`, wire code `4`).
    CompatibilitySuiteId,
    /// [`PrincipalIdFormDescriptor`] domain (`"principal_id"`, wire code `5`).
    PrincipalId,
    /// [`ParameterSetDigestFormDescriptor`] domain (`"parameter_set_digest"`, wire code `6`).
    ParameterSetDigest,
    /// [`HandshakeKeyCommitmentFormDescriptor`] domain (`"handshake_key_commitment"`, wire code `7`).
    HandshakeKeyCommitment,
    /// [`PqKeyCommitmentFormDescriptor`] domain (`"pq_key_commitment"`, wire code `8`).
    PqKeyCommitment,
    /// [`CredentialProductFormDescriptor`] domain (`"credential_product"`, wire code `9`).
    CredentialProduct,
    /// [`EnvelopePublicKeyFormDescriptor`] domain (`"envelope_public_key"`, wire code `10`).
    EnvelopePublicKey,
    /// [`EnvelopeSecretKeyFormDescriptor`] domain (`"envelope_secret_key"`, wire code `11`).
    EnvelopeSecretKey,
    /// [`PopStatementFormDescriptor`] domain (`"pop_statement"`, wire code `12`).
    PopStatement,
    /// [`EnvelopeProductFormDescriptor`] domain (`"envelope_product"`, wire code `13`).
    EnvelopeProduct,
    /// [`WrapCoinsFormDescriptor`] domain (`"wrap_coins"`, wire code `14`).
    WrapCoins,
}

/// Two-arm boundary admission return type for [`EnvelopeSlotFormKind`].
pub type EnvelopeSlotFormKindAdmissionReturn =
    Result<EnvelopeSlotFormKind, EnvelopeErrorValidationFailure>;

/// Closed receipt-form descriptor sum uniting every closed form descriptor and single-use commit mode across [`crate::declaration::EnvelopeInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeSlotFormDescriptor {
    /// Secret wrapper form descriptor (`KeyGenerationSeed` and `PairwiseSecretsPayload`).
    Secret(SecretFormDescriptor),
    /// Single-use wrapper form descriptor (`WrapCoins` receipt inspection).
    SingleUse(SingleUseFormDescriptor),
    /// Single-use consumption commit mode (`WrapCoins` scope-governed commit-mode checks).
    CommitMode(SingleUseCommitMode),
    /// Compatibility-suite identifier form descriptor (`CompatibilitySuite`).
    CompatibilitySuiteId(CompatibilitySuiteIdFormDescriptor),
    /// Recipient principal identifier form descriptor (`RecipientPrincipal`).
    PrincipalId(PrincipalIdFormDescriptor),
    /// Parameter-set digest form descriptor (`ParameterSetDigest`).
    ParameterSetDigest(ParameterSetDigestFormDescriptor),
    /// Handshake signer key-commitment form descriptor (`SignerKeyCommitment`).
    HandshakeKeyCommitment(HandshakeKeyCommitmentFormDescriptor),
    /// Post-quantum `ML-DSA-87` anchor key-commitment form descriptor (`RootPqAnchor` and `ReaderPqAnchor`).
    PqKeyCommitment(PqKeyCommitmentFormDescriptor),
    /// Bearer credential product form descriptor (`CredentialPayload`).
    CredentialProduct(CredentialProductFormDescriptor),
    /// Recipient or pairwise public-key product form descriptor (`RecipientPublicKey`).
    EnvelopePublicKey(EnvelopePublicKeyFormDescriptor),
    /// Recipient or pairwise secret-key product form descriptor (`RecipientSecretKey`).
    EnvelopeSecretKey(EnvelopeSecretKeyFormDescriptor),
    /// Registration or pairwise device-binding proof-of-possession form descriptor (`PopStatement`).
    PopStatement(PopStatementFormDescriptor),
    /// Wrapped-credential or pairwise secret-sync envelope product form descriptor (`WrappedEnvelope`).
    EnvelopeProduct(EnvelopeProductFormDescriptor),
    /// Move-only single-use wrap-coins product form descriptor (`WrapCoins`).
    WrapCoins(WrapCoinsFormDescriptor),
}

/// Closed descriptor domain admitted by [`crate::declaration::EnvelopeInputSlot::WrapCoins`] inside [`EnvelopeSlotFormMismatch::WrapCoins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeWrapCoinsSlotForm {
    /// Move-only single-use [`WrapCoinsFormDescriptor`] product form descriptor.
    WrapCoins(WrapCoinsFormDescriptor),
    /// Boundary [`SingleUseFormDescriptor`] wrapper form descriptor.
    SingleUse(SingleUseFormDescriptor),
    /// Boundary [`SingleUseCommitMode`] consumption commit mode.
    CommitMode(SingleUseCommitMode),
}

/// Slot-scoped receipt-form mismatch pairing each [`crate::declaration::EnvelopeInputSlot`] strictly with a descriptor in its declared domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeSlotFormMismatch {
    /// Mismatched [`SecretFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::KeyGenerationSeed`].
    KeyGenerationSeed(SecretFormDescriptor),
    /// Mismatched [`CompatibilitySuiteIdFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::CompatibilitySuite`].
    CompatibilitySuite(CompatibilitySuiteIdFormDescriptor),
    /// Mismatched [`PrincipalIdFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::RecipientPrincipal`].
    RecipientPrincipal(PrincipalIdFormDescriptor),
    /// Mismatched [`HandshakeKeyCommitmentFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::SignerKeyCommitment`].
    SignerKeyCommitment(HandshakeKeyCommitmentFormDescriptor),
    /// Mismatched [`PqKeyCommitmentFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::RootPqAnchor`].
    RootPqAnchor(PqKeyCommitmentFormDescriptor),
    /// Mismatched [`PqKeyCommitmentFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::ReaderPqAnchor`].
    ReaderPqAnchor(PqKeyCommitmentFormDescriptor),
    /// Mismatched [`EnvelopePublicKeyFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::RecipientPublicKey`].
    RecipientPublicKey(EnvelopePublicKeyFormDescriptor),
    /// Mismatched [`EnvelopeSecretKeyFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::RecipientSecretKey`].
    RecipientSecretKey(EnvelopeSecretKeyFormDescriptor),
    /// Mismatched [`PopStatementFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::PopStatement`].
    PopStatement(PopStatementFormDescriptor),
    /// Mismatched [`ParameterSetDigestFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::ParameterSetDigest`].
    ParameterSetDigest(ParameterSetDigestFormDescriptor),
    /// Mismatched [`CredentialProductFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::CredentialPayload`].
    CredentialPayload(CredentialProductFormDescriptor),
    /// Mismatched [`SecretFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::PairwiseSecretsPayload`].
    PairwiseSecretsPayload(SecretFormDescriptor),
    /// Mismatched [`EnvelopeWrapCoinsSlotForm`] observed on [`crate::declaration::EnvelopeInputSlot::WrapCoins`].
    WrapCoins(EnvelopeWrapCoinsSlotForm),
    /// Mismatched [`EnvelopeProductFormDescriptor`] observed on [`crate::declaration::EnvelopeInputSlot::WrappedEnvelope`].
    WrappedEnvelope(EnvelopeProductFormDescriptor),
}

/// Pre-decode receipt-form or plan-compatibility refusal reason carried by [`EnvelopeRefusalDetail::ReceiptFormRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeReceiptRefusalReason {
    /// Received slot form descriptor violated an input slot's expected form or cross-slot relation.
    SlotFormMismatch {
        /// Domain-matched slot and descriptor mismatch.
        mismatch: EnvelopeSlotFormMismatch,
        /// Optional cross-slot relation violated across input slots.
        violated_relation: Option<EnvelopeCrossSlotRelation>,
    },
    /// Selected member's channel role differed from the stage plan or payload channel role.
    ChannelRoleMismatch {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Channel role required by `member`.
        expected_role: EnvelopeChannelRole,
        /// Channel role presented by the stage plan or payload.
        received_role: EnvelopeChannelRole,
    },
    /// Stage plan operation differed from the invocation payload operation.
    OperationMismatch {
        /// Expected [`EnvelopeOperation`] declared by the stage plan.
        expected_operation: EnvelopeOperation,
        /// Received [`EnvelopeOperation`] carried by the invocation payload.
        received_operation: EnvelopeOperation,
    },
    /// Selected member refuses the requested bearer [`CredentialForm`] (`CR-04`, `IW-05`).
    DisallowedCredentialForm {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Rejected [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Selected member refuses the requested `Q17g` [`PairwiseHpkeKemId`] (`IW-05`).
    DisallowedPairwiseKemId {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Rejected `Q17g` [`PairwiseHpkeKemId`].
        hpke_kem_id: PairwiseHpkeKemId,
    },
    /// Selected member refuses the requested [`SingleUseCommitMode`] for `wrap_coins_scope`.
    DisallowedWrapCommitMode {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Rejected [`SingleUseCommitMode`].
        commit_mode: SingleUseCommitMode,
        /// Identity scope of the single-use `WrapCoinsProduct`.
        wrap_coins_scope: SingleUseScope,
    },
    /// Selected member refuses the requested [`SuiteChainFormsIdentifier`] chain-forms profile (`CR-04@v3`).
    DisallowedChainForms {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Rejected [`SuiteChainFormsIdentifier`] chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Selected member refuses a classical-inclusive [`HandshakeKeyCommitmentFormDescriptor`] on post-quantum [`SuiteChainFormsIdentifier::ChainPq`] (`CR-04@v3`).
    ClassicalSignerCommitmentOnPostQuantumChain {
        /// Selected [`EnvelopeIdentifier`] member.
        member: EnvelopeIdentifier,
        /// Post-quantum [`SuiteChainFormsIdentifier`] chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Rejected classical-inclusive [`HandshakeKeyCommitmentFormDescriptor`].
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Key-only idempotency resume was presented to a stateless in-process envelope operation.
    UnsupportedKeyOnlyResume {
        /// Stateless [`EnvelopeOperation`] that refused key-only resume.
        operation: EnvelopeOperation,
    },
}

/// Closed six-variant family-level refusal schema where no live concrete member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeRefusalDetail {
    /// Pre-decode receipt-form or plan-compatibility refusal before committing single-use inputs.
    ReceiptFormRefusal {
        /// Specific typed pre-decode receipt refusal reason.
        reason: EnvelopeReceiptRefusalReason,
    },
    /// Requested [`EnvelopeIdentifier`] was absent from the caller's registered member map.
    UnselectedIdentifier {
        /// Unregistered [`EnvelopeIdentifier`].
        identifier: EnvelopeIdentifier,
    },
    /// Data-only settled failure observation replayed from durable idempotency records.
    ReplayedFailure {
        /// Narrowed lease-fenced settled-failure [`ObservedSettlementOutcome`] holding zero stored errors or codes.
        outcome: ObservedSettlementOutcome,
    },
    /// Active concurrent lease conflict under the stage's idempotency key.
    LiveLeaseConflict,
    /// Retry payload fingerprint differed from the recorded idempotency key fingerprint.
    KeyPayloadMismatch,
    /// Recorded single-use output under the idempotency key was already claimed once.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned thread-safe opaque concrete member error handle (`Box<dyn std::error::Error + Send + Sync + 'static>`).
pub type OpaqueEnvelopeMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed two-arm [`EnvelopeError`] cause pairing either an opaque concrete member source or a closed [`EnvelopeRefusalDetail`].
#[derive(Debug)]
pub enum EnvelopeErrorCause {
    /// Concrete's typed member error carried unchanged with unique thread-safe ownership.
    MemberSource(OpaqueEnvelopeMemberSource),
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(EnvelopeRefusalDetail),
}

/// Move-only bundle carrying unconsumed single-use [`WrapCoinsProduct`] randomness on pre-effect refusals (`CR-04@v3`, `IW-05@v2`).
pub struct EnvelopeUnconsumedSingleUseInputs {
    /// Optional unconsumed move-only [`WrapCoinsProduct`] corresponding to [`crate::declaration::EnvelopeInputSlot::WrapCoins`].
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Move-only non-replay failure cause consumed by [`EnvelopeInfallibleErrorParams`] for [`EnvelopeError::new`].
#[derive(Debug)]
pub enum EnvelopeInfallibleErrorCause {
    /// Concrete's typed member error carried unchanged with unique thread-safe ownership.
    MemberSource(OpaqueEnvelopeMemberSource),
    /// Pre-decode receipt-form or plan-compatibility refusal before committing single-use inputs.
    ReceiptFormRefusal {
        /// Specific typed pre-decode receipt refusal reason.
        reason: EnvelopeReceiptRefusalReason,
    },
    /// Requested [`EnvelopeIdentifier`] was absent from the caller's registered member map.
    UnselectedIdentifier {
        /// Unregistered [`EnvelopeIdentifier`].
        identifier: EnvelopeIdentifier,
    },
    /// Active concurrent lease conflict under the stage's idempotency key.
    LiveLeaseConflict,
    /// Retry payload fingerprint differed from the recorded idempotency key fingerprint.
    KeyPayloadMismatch,
    /// Recorded single-use output under the idempotency key was already claimed once.
    AlreadyClaimedSingleUseOutput,
}

/// Move-only typed constructor parameters for [`EnvelopeError::new`] encoding disposition and single-use recovery invariants by construction.
#[derive(Debug)]
pub enum EnvelopeInfallibleErrorParams {
    /// Payload, form, or member refusal with zero irreversible side effects performed (`CR-04@v3`, `IW-05@v2`).
    ValueRefusal {
        /// Non-replay member source or family refusal cause.
        cause: EnvelopeInfallibleErrorCause,
        /// Move-only unconsumed single-use [`WrapCoinsProduct`] recovery bundle.
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
    },
    /// Failure before an irreversible effect enters in-flight durable store custody (`CR-04@v3`, `IW-05@v2`).
    PreEffectFailure {
        /// Non-replay member source or family refusal cause.
        cause: EnvelopeInfallibleErrorCause,
        /// Move-only unconsumed single-use [`WrapCoinsProduct`] recovery bundle.
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
    },
    /// Observed failure after an irreversible effect settled, carrying zero single-use inputs.
    SettledPostEffectFailure {
        /// Non-replay member source or family refusal cause.
        cause: EnvelopeInfallibleErrorCause,
    },
    /// Failure while an irreversible effect is in flight and unsettled, carrying zero single-use inputs.
    AmbiguousInFlightFailure {
        /// Non-replay member source or family refusal cause.
        cause: EnvelopeInfallibleErrorCause,
    },
    /// Data-only settled failure observation narrowed via [`boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope::into_narrowing`], carrying zero single-use inputs.
    ReplayedFailure {
        /// Concrete-independent failure disposition classifying the replayed settlement.
        disposition: EnvelopeDisposition,
        /// Narrowed lease-fenced [`ObservedSettlementOutcome`] record.
        outcome: ObservedSettlementOutcome,
    },
}

/// Constructor input moving failure disposition, cause, and unconsumed single-use inputs into [`EnvelopeError::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeErrorConstructorParams {
    /// Concrete-independent failure disposition classifying effect custody posture.
    pub disposition: EnvelopeDisposition,
    /// Opaque member source or closed family-level refusal detail.
    pub cause: EnvelopeErrorCause,
    /// Move-only single-use [`WrapCoinsProduct`] recovery bundle (permitted solely on non-replay pre-effect refusals).
    pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}

/// Decomposed owned components moved out of a validated [`EnvelopeError`] via [`EnvelopeError::into_parts`].
#[derive(Debug)]
pub struct EnvelopeErrorParts {
    /// Validated failure disposition.
    pub disposition: EnvelopeDisposition,
    /// Validated opaque member source or closed family-level refusal detail.
    pub cause: EnvelopeErrorCause,
    /// Validated move-only single-use [`WrapCoinsProduct`] recovery bundle.
    pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}

/// Two-arm return type for [`EnvelopeError::try_new`].
pub type EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>;

/// Validated concrete-independent `envelope-port` family error carrying opaque member sources and pre-effect single-use input recovery (`CR-04@v3`, `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v3, IW-05@v2, BRANCH-ERROR-NEW-INFALLIBLE, BRANCH-ERROR-INSPECT-AND-DOWNCAST, BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: EnvelopeError::new constructs a validated ValueRefusal error infallibly, preserving unconsumed single-use WrapCoinsProduct with form-descriptor-only Debug/Display output and returning the intact wrapper by move via into_unconsumed_wrap_coins.
/// // Arrange: construct a Q17g MlKem1024PairwiseSecretSync WrapCoinsProduct holding ASCII marker "PAIRWISE_HEDGED_COIN_SECRET_32B!" and a DisallowedCredentialForm ReceiptFormRefusal under EnvelopeInfallibleErrorParams::ValueRefusal.
/// // Act: construct EnvelopeError infallibly via EnvelopeError::new, inspect projections and Debug/Display strings, extract WrapCoinsProduct by move, and commit the recovered product under OutputEmission.
/// // Assert: disposition is ValueRefusal, cause_kind is FamilyRefusal, refusal_kind is Some(ReceiptFormRefusal), has_unconsumed_single_use_inputs is true, unconsumed_wrap_coins_form is Some(MlKem1024PairwiseSecretSync), Debug and Display omit the secret marker, and the recovered WrapCoinsProduct commits cleanly under OutputEmission.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use envelope_port::declaration::EnvelopeIdentifier;
/// use envelope_port::error::{
///     EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeInfallibleErrorCause,
///     EnvelopeInfallibleErrorParams, EnvelopeReceiptRefusalReason, EnvelopeRefusalKind,
///     EnvelopeUnconsumedSingleUseInputs,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseWrapCoinsView,
///     WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams,
///     WrapCoinsView,
/// };
///
/// // Arrange
/// let hedged_coin = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///     },
///     secret_bytes: b"PAIRWISE_HEDGED_COIN_SECRET_32B!".to_vec(),
/// })?;
/// let wrap_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x5A_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: hedged_coin,
///     }),
/// })?;
/// let error = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///     cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
///         reason: EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
///             member: EnvelopeIdentifier::MlweCat5,
///             credential_form: CredentialForm::C12MpCat3Asset,
///         },
///     },
///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
///         wrap_coins,
///     ),
/// });
///
/// // Act
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let disposition = error.disposition();
/// let cause_kind = error.cause_kind();
/// let refusal_kind = error.refusal_kind();
/// let has_unconsumed = error.has_unconsumed_single_use_inputs();
/// let coins_form = error.unconsumed_wrap_coins_form();
/// let recovered = error.into_unconsumed_wrap_coins();
///
/// // Assert
/// assert_eq!(disposition, EnvelopeDisposition::ValueRefusal);
/// assert_eq!(cause_kind, EnvelopeCauseKind::FamilyRefusal);
/// assert_eq!(refusal_kind, Some(EnvelopeRefusalKind::ReceiptFormRefusal));
/// assert!(has_unconsumed);
/// assert_eq!(coins_form, Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync));
/// assert!(!debug_text.contains("PAIRWISE_HEDGED_COIN_SECRET_32B!"));
/// assert!(!display_text.contains("PAIRWISE_HEDGED_COIN_SECRET_32B!"));
/// let recovered_coins = recovered.ok_or("expected unconsumed wrap coins")?;
/// let commit_receipt = recovered_coins.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
/// assert_eq!(commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EnvelopeError {
    /// Concrete-independent failure disposition.
    pub(super) disposition: EnvelopeDisposition,
    /// Uniquely owned opaque member error or closed family-level refusal detail.
    pub(super) cause: EnvelopeErrorCause,
    /// Unconsumed move-only single-use [`WrapCoinsProduct`] bundle preserved on pre-effect refusals.
    pub(super) unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}

/// Secret-free validation and boundary admission failure for [`super`] identifiers and [`EnvelopeError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeErrorValidationFailure {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: EnvelopeErrorDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: EnvelopeErrorDomain,
        /// Rejected `u8` wire code.
        wire_code: u8,
    },
    /// Unconsumed single-use `WrapCoinsProduct` was attached to a post-effect or ambiguous in-flight disposition.
    UnconsumedSingleUseDisallowedForDisposition {
        /// Post-effect or ambiguous in-flight [`EnvelopeDisposition`] that refused single-use recovery.
        disposition: EnvelopeDisposition,
        /// Form descriptor of the rejected unconsumed [`WrapCoinsProduct`].
        wrap_coins_form: WrapCoinsFormDescriptor,
    },
    /// Unconsumed single-use `WrapCoinsProduct` was attached to [`EnvelopeRefusalDetail::ReplayedFailure`].
    UnconsumedSingleUseDisallowedOnReplayedFailure {
        /// Supplied [`EnvelopeDisposition`].
        disposition: EnvelopeDisposition,
        /// Form descriptor of the rejected unconsumed [`WrapCoinsProduct`].
        wrap_coins_form: WrapCoinsFormDescriptor,
    },
}

/// Move-only construction refusal returned by [`EnvelopeError::try_new`], preserving any unconsumed [`WrapCoinsProduct`] by move.
pub struct EnvelopeErrorConstructionError {
    /// Secret-free validation failure explaining why [`EnvelopeError::try_new`] refused construction.
    pub(super) reason: EnvelopeErrorValidationFailure,
    /// Preserved move-only single-use [`WrapCoinsProduct`] bundle so rejected construction never drops single-use inputs silently.
    pub(super) unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}
