//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for slot keys, transcript contexts, plan parameters, and input/output form bundles in [`super`], re-exporting custody and declaration builders.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    CommitRevealWrapBootstrapForms, MIN_PAIRING_SESSION_NONCE, PAIRING_COMMITMENT_BYTES,
    PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStagePlanParams, PairingStagePlanParamsConstructorParams,
    PairingTranscriptContext, PairingTranscriptContextConstructorParams,
    PairingTranscriptFingerprintParams, Qr512WrapBootstrapForms, ReaderBootstrapInputForms,
    ReaderUnwrapSecretsInputForms, RecipientDeliverySecretForm, RootChallengeInputForms,
    RootWrapBootstrapInputForms, RootWrapSecretsInputForms, SyncedEnvelopeSecretSlotKey,
    SyncedEnvelopeSecretSlotKeyConstructorParams, VerifiedAdmissionSettlementTier,
};

pub use super::mock_custody_and_decl::{
    CommitRevealRootWrapRecoveryOverrides, ConsumedPairingDecapsulationKeyOverrides,
    HedgedCoinsRecoveryOverrides, PairingStageDeclarationConstructorParamsOverrides,
    Q17gDeclarationParamsOverrides, QrRootWrapRecoveryOverrides, ReaderUnwrapRecoveryOverrides,
    SingleUsePairingDecapsulationKeyCommitErrorOverrides,
    SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
    build_commit_reveal_root_wrap_recovery, build_consumed_pairing_decapsulation_key,
    build_hedged_coins_recovery, build_pairing_stage_declaration,
    build_pairing_stage_declaration_constructor_params, build_q17g_declaration_params,
    build_qr_root_wrap_recovery, build_reader_unwrap_recovery,
    build_single_use_pairing_decapsulation_key,
    build_single_use_pairing_decapsulation_key_commit_error,
    build_single_use_pairing_decapsulation_key_constructor_params,
};
pub use super::mock_output_forms::{
    IssuedChallengeOutputFormsOverrides, PairingOutputFormInheritanceOverrides,
    PreparedBootstrapOutputFormsOverrides, SyncedReaderSecretsOutputFormsOverrides,
    WrappedSecretsOutputFormsOverrides, build_issued_challenge_output_forms,
    build_pairing_output_form_inheritance, build_prepared_bootstrap_output_forms,
    build_synced_reader_secrets_output_forms, build_wrapped_secrets_output_forms,
};

const DEFAULT_PARAMETER_SET_DIGEST_BYTE: u8 = 0x11_u8;
const DEFAULT_ADMISSION_TX_DIGEST_BYTE: u8 = 0x22_u8;

const DEFAULT_ROOT_STATIC_HEDGE_SALT_FORM: SecretFormDescriptor =
    SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };

const DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

const DEFAULT_PRESENCE_NONCE_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };

/// Optional field overrides for [`build_synced_envelope_secret_slot_key_constructor_params`] and [`build_synced_envelope_secret_slot_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
    /// Optional replacement narrowed [`RecipientDeliverySecretForm`].
    pub secret_form: Option<RecipientDeliverySecretForm>,
    /// Optional replacement `64`-byte parameter-set digest array.
    pub parameter_set_digest_bytes: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
}

/// Builds valid [`SyncedEnvelopeSecretSlotKeyConstructorParams`].
#[must_use]
pub fn build_synced_envelope_secret_slot_key_constructor_params(
    overrides: SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
) -> SyncedEnvelopeSecretSlotKeyConstructorParams {
    SyncedEnvelopeSecretSlotKeyConstructorParams {
        secret_form: overrides
            .secret_form
            .unwrap_or(RecipientDeliverySecretForm::ModuleLweCat5),
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_PARAMETER_SET_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES]),
    }
}

/// Builds a real validated [`SyncedEnvelopeSecretSlotKey`] via [`SyncedEnvelopeSecretSlotKey::try_new`].
#[must_use]
pub fn build_synced_envelope_secret_slot_key(
    overrides: SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
) -> SyncedEnvelopeSecretSlotKey {
    SyncedEnvelopeSecretSlotKey::try_new(build_synced_envelope_secret_slot_key_constructor_params(
        overrides,
    ))
    .expect("built SyncedEnvelopeSecretSlotKeyConstructorParams satisfy non-zero digest invariants")
}

/// Optional field overrides for [`build_pairing_transcript_context_constructor_params`] and [`build_pairing_transcript_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingTranscriptContextConstructorParamsOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement `64`-byte admission transaction digest array.
    pub admission_tx_digest: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement [`VerifiedAdmissionSettlementTier`].
    pub observed_admission_tier: Option<VerifiedAdmissionSettlementTier>,
    /// Optional replacement explicit nonzero session nonce (`>= MIN_PAIRING_SESSION_NONCE`).
    pub explicit_session_nonce: Option<u64>,
}

/// Builds valid [`PairingTranscriptContextConstructorParams`].
#[must_use]
pub fn build_pairing_transcript_context_constructor_params(
    overrides: PairingTranscriptContextConstructorParamsOverrides,
) -> PairingTranscriptContextConstructorParams {
    PairingTranscriptContextConstructorParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        admission_tx_digest: overrides
            .admission_tx_digest
            .unwrap_or([DEFAULT_ADMISSION_TX_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES]),
        observed_admission_tier: overrides
            .observed_admission_tier
            .unwrap_or(VerifiedAdmissionSettlementTier::Hard),
        explicit_session_nonce: overrides
            .explicit_session_nonce
            .unwrap_or(MIN_PAIRING_SESSION_NONCE),
    }
}

/// Builds a real validated [`PairingTranscriptContext`] via [`PairingTranscriptContext::try_new`].
#[must_use]
pub fn build_pairing_transcript_context(
    overrides: PairingTranscriptContextConstructorParamsOverrides,
) -> PairingTranscriptContext {
    PairingTranscriptContext::try_new(build_pairing_transcript_context_constructor_params(
        overrides,
    ))
    .expect(
        "built PairingTranscriptContextConstructorParams satisfy non-zero transcript invariants",
    )
}

/// Unit overrides struct for [`build_pairing_transcript_fingerprint_params`], whose borrowed fields are handed explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingTranscriptFingerprintParamsOverrides;

/// Builds [`PairingTranscriptFingerprintParams`] from handed `&'a SecretWrapper` and `&'a [u8]` references.
#[must_use]
pub fn build_pairing_transcript_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    _overrides: PairingTranscriptFingerprintParamsOverrides,
) -> PairingTranscriptFingerprintParams<'a> {
    PairingTranscriptFingerprintParams { secret, digest_key }
}

/// Optional field overrides for [`build_pairing_stage_plan_params_constructor_params`] and [`build_pairing_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PairingSessionFormDescriptor`].
    pub session_form: Option<PairingSessionFormDescriptor>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`VerifiedAdmissionSettlementTier`].
    pub minimum_admission_tier: Option<VerifiedAdmissionSettlementTier>,
    /// Optional replacement synced recipient secret forms set.
    pub synced_recipient_secret_forms: Option<BTreeSet<RecipientDeliverySecretForm>>,
}

/// Builds valid [`PairingStagePlanParamsConstructorParams`].
#[must_use]
pub fn build_pairing_stage_plan_params_constructor_params(
    overrides: PairingStagePlanParamsConstructorParamsOverrides,
) -> PairingStagePlanParamsConstructorParams {
    PairingStagePlanParamsConstructorParams {
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        session_form: overrides
            .session_form
            .unwrap_or(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        minimum_admission_tier: overrides
            .minimum_admission_tier
            .unwrap_or(VerifiedAdmissionSettlementTier::Hard),
        synced_recipient_secret_forms: overrides
            .synced_recipient_secret_forms
            .unwrap_or_else(|| BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5])),
    }
}

/// Builds a real validated [`PairingStagePlanParams`] via [`PairingStagePlanParams::try_new`].
#[must_use]
pub fn build_pairing_stage_plan_params(
    overrides: PairingStagePlanParamsConstructorParamsOverrides,
) -> PairingStagePlanParams {
    PairingStagePlanParams::try_new(build_pairing_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect("built PairingStagePlanParamsConstructorParams satisfy cross-form and chain invariants")
}

/// Optional field overrides for [`build_reader_bootstrap_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReaderBootstrapInputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub reader_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds valid [`ReaderBootstrapInputForms`].
#[must_use]
pub fn build_reader_bootstrap_input_forms(
    overrides: ReaderBootstrapInputFormsOverrides,
) -> ReaderBootstrapInputForms {
    ReaderBootstrapInputForms {
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_device_commitment_form: overrides
            .reader_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_root_challenge_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RootChallengeInputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement reader [`HandshakeKeyCommitmentFormDescriptor`].
    pub reader_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement root [`HandshakeKeyCommitmentFormDescriptor`].
    pub root_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub reader_ephemeral_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub device_binding_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement root static hedge salt [`SecretFormDescriptor`].
    pub root_static_hedge_salt_form: Option<SecretFormDescriptor>,
    /// Optional replacement [`WrapCoinsFormDescriptor`].
    pub hedged_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
}

/// Builds valid [`RootChallengeInputForms`].
#[must_use]
pub fn build_root_challenge_input_forms(
    overrides: RootChallengeInputFormsOverrides,
) -> RootChallengeInputForms {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    RootChallengeInputForms {
        kem_suite,
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_device_commitment_form: overrides
            .reader_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        root_device_commitment_form: overrides
            .root_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        reader_ephemeral_public_key_form: overrides
            .reader_ephemeral_public_key_form
            .unwrap_or_else(|| kem_suite.ephemeral_public_key_form()),
        device_binding_pop_form: overrides
            .device_binding_pop_form
            .unwrap_or_else(|| kem_suite.device_binding_pop_form()),
        root_static_hedge_salt_form: overrides
            .root_static_hedge_salt_form
            .unwrap_or(DEFAULT_ROOT_STATIC_HEDGE_SALT_FORM),
        hedged_wrap_coins_form: overrides
            .hedged_wrap_coins_form
            .unwrap_or_else(|| kem_suite.hedged_wrap_coins_form()),
    }
}

/// Optional field overrides for [`build_qr512_wrap_bootstrap_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Qr512WrapBootstrapFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub reader_ephemeral_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub device_binding_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement root static hedge salt [`SecretFormDescriptor`].
    pub root_static_hedge_salt_form: Option<SecretFormDescriptor>,
    /// Optional replacement [`WrapCoinsFormDescriptor`].
    pub hedged_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
}

/// Builds valid [`Qr512WrapBootstrapForms`].
#[must_use]
pub fn build_qr512_wrap_bootstrap_forms(
    overrides: Qr512WrapBootstrapFormsOverrides,
) -> Qr512WrapBootstrapForms {
    Qr512WrapBootstrapForms {
        reader_ephemeral_public_key_form: overrides
            .reader_ephemeral_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        device_binding_pop_form: overrides
            .device_binding_pop_form
            .unwrap_or(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
        root_static_hedge_salt_form: overrides
            .root_static_hedge_salt_form
            .unwrap_or(DEFAULT_ROOT_STATIC_HEDGE_SALT_FORM),
        hedged_wrap_coins_form: overrides
            .hedged_wrap_coins_form
            .unwrap_or(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
    }
}

/// Optional field overrides for [`build_commit_reveal_wrap_bootstrap_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CommitRevealWrapBootstrapFormsOverrides {
    /// Optional replacement pre-established session key [`SingleUseFormDescriptor`].
    pub pre_established_session_key_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement commit-reveal `r_R` token [`SingleUseFormDescriptor`].
    pub commit_reveal_token_form: Option<SingleUseFormDescriptor>,
}

/// Builds valid [`CommitRevealWrapBootstrapForms`].
#[must_use]
pub fn build_commit_reveal_wrap_bootstrap_forms(
    overrides: CommitRevealWrapBootstrapFormsOverrides,
) -> CommitRevealWrapBootstrapForms {
    CommitRevealWrapBootstrapForms {
        pre_established_session_key_form: overrides
            .pre_established_session_key_form
            .unwrap_or(DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM),
        commit_reveal_token_form: overrides
            .commit_reveal_token_form
            .unwrap_or(DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM),
    }
}

/// Optional field overrides for [`build_root_wrap_secrets_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RootWrapSecretsInputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement reader [`HandshakeKeyCommitmentFormDescriptor`].
    pub reader_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement root [`HandshakeKeyCommitmentFormDescriptor`].
    pub root_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`RootWrapBootstrapInputForms`].
    pub bootstrap: Option<RootWrapBootstrapInputForms>,
    /// Optional replacement local presence nonce [`SingleUseFormDescriptor`].
    pub local_presence_nonce_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement widened recipient secret-key forms set.
    pub recipient_secret_key_forms: Option<BTreeSet<EnvelopeSecretKeyFormDescriptor>>,
}

/// Builds valid [`RootWrapSecretsInputForms`].
#[must_use]
pub fn build_root_wrap_secrets_input_forms(
    overrides: RootWrapSecretsInputFormsOverrides,
) -> RootWrapSecretsInputForms {
    RootWrapSecretsInputForms {
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_device_commitment_form: overrides
            .reader_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        root_device_commitment_form: overrides
            .root_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        bootstrap: overrides.bootstrap.unwrap_or_else(|| {
            RootWrapBootstrapInputForms::CommitRevealSession(
                build_commit_reveal_wrap_bootstrap_forms(
                    CommitRevealWrapBootstrapFormsOverrides::default(),
                ),
            )
        }),
        local_presence_nonce_form: overrides
            .local_presence_nonce_form
            .unwrap_or(DEFAULT_PRESENCE_NONCE_SINGLE_USE_FORM),
        recipient_secret_key_forms: overrides.recipient_secret_key_forms.unwrap_or_else(|| {
            BTreeSet::from([EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient])
        }),
    }
}

/// Optional field overrides for [`build_reader_unwrap_secrets_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReaderUnwrapSecretsInputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement reader [`HandshakeKeyCommitmentFormDescriptor`].
    pub reader_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement root [`HandshakeKeyCommitmentFormDescriptor`].
    pub root_device_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement ephemeral `dk_pair` [`EnvelopeSecretKeyFormDescriptor`].
    pub ephemeral_decapsulation_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement decapsulation session guard [`SingleUseFormDescriptor`].
    pub decapsulation_session_guard_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement local presence nonce [`SingleUseFormDescriptor`].
    pub local_presence_nonce_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement pairwise sync [`EnvelopeProductFormDescriptor`].
    pub pairwise_sync_envelope_form: Option<EnvelopeProductFormDescriptor>,
}

/// Builds valid [`ReaderUnwrapSecretsInputForms`].
#[must_use]
pub fn build_reader_unwrap_secrets_input_forms(
    overrides: ReaderUnwrapSecretsInputFormsOverrides,
) -> ReaderUnwrapSecretsInputForms {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    ReaderUnwrapSecretsInputForms {
        kem_suite,
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_device_commitment_form: overrides
            .reader_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        root_device_commitment_form: overrides
            .root_device_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        ephemeral_decapsulation_key_form: overrides
            .ephemeral_decapsulation_key_form
            .unwrap_or_else(|| kem_suite.ephemeral_secret_key_form()),
        decapsulation_session_guard_form: overrides
            .decapsulation_session_guard_form
            .unwrap_or(DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM),
        local_presence_nonce_form: overrides
            .local_presence_nonce_form
            .unwrap_or(DEFAULT_PRESENCE_NONCE_SINGLE_USE_FORM),
        pairwise_sync_envelope_form: overrides
            .pairwise_sync_envelope_form
            .unwrap_or_else(|| kem_suite.pairwise_sync_envelope_form()),
    }
}
