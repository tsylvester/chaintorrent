//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for call parameters, execution metadata, payload refusal params, [`PairingStagePayload`], challenge ciphertexts, bootstrap artifacts, and [`SyncedRecipientSecretEntry`] in [`super`], re-exporting input-arm and output builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestView,
    SettlementTierIdentifier, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    SEC1_UNCOMPRESSED_POINT_TAG, build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    MIN_PAIRING_SESSION_NONCE, PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingInputSlot, PairingStagePlanParams,
    PairingStagePlanParamsConstructorParamsOverrides, PairingTranscriptContext,
    PairingTranscriptContextConstructorParamsOverrides, build_pairing_stage_plan_params,
    build_pairing_transcript_context,
};
use crate::error::{PairingPreEffectDisposition, PairingPreEffectRefusalDetail};

use super::interface::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactConstructorParams,
    CommitRevealBootstrapArtifactParts, MlKem1024ChallengeCiphertext,
    MlKem1024ChallengeCiphertextConstructorParams, MlKem1024P384ChallengeCiphertext,
    MlKem1024P384ChallengeCiphertextConstructorParams, PairingExecutionMetadata,
    PairingPayloadRefusalParams, PairingStageInput, PairingStagePayload, PairingStagePortParams,
    ScannedQr512BootstrapArtifact, ScannedQr512BootstrapArtifactConstructorParams,
    SyncedRecipientSecretEntry,
};

pub use super::mock_inputs_outputs::{
    CommitRevealWrapBootstrapInputOverrides, Qr512WrapBootstrapInputOverrides,
    ReaderBootstrapInputOverrides, ReaderUnwrapSecretsInputOverrides, RootChallengeInputOverrides,
    RootWrapSecretsInputOverrides, build_commit_reveal_wrap_bootstrap_input,
    build_qr512_wrap_bootstrap_input, build_reader_bootstrap_input,
    build_reader_unwrap_secrets_input, build_root_challenge_input, build_root_wrap_secrets_input,
};
pub use super::mock_outputs::{
    IssuedRootChallengeOutputConstructorParamsOverrides, IssuedRootChallengeOutputPartsOverrides,
    PreparedReaderBootstrapOutputConstructorParamsOverrides,
    PreparedReaderBootstrapOutputPartsOverrides,
    SyncedReaderSecretsOutputConstructorParamsOverrides,
    WrappedSecretsOutputConstructorParamsOverrides, build_issued_root_challenge_output,
    build_issued_root_challenge_output_constructor_params,
    build_issued_root_challenge_output_parts, build_prepared_reader_bootstrap_output,
    build_prepared_reader_bootstrap_output_constructor_params,
    build_prepared_reader_bootstrap_output_parts, build_synced_reader_secrets_output,
    build_synced_reader_secrets_output_constructor_params, build_wrapped_secrets_output,
    build_wrapped_secrets_output_constructor_params,
};

pub(super) const DEFAULT_MLKEM_CHALLENGE_CT_BYTE: u8 = 0x1A_u8;
pub(super) const DEFAULT_HYBRID_P384_X_BYTE: u8 = 0x2B_u8;
pub(super) const DEFAULT_HYBRID_P384_Y_BYTE: u8 = 0x3C_u8;
pub(super) const DEFAULT_QR_COMMITMENT_BYTE: u8 = 0x4D_u8;
pub(super) const DEFAULT_PRE_COMMITMENT_CMT_R_BYTE: u8 = 0x5E_u8;
pub(super) const DEFAULT_SYNCED_PARAM_DIGEST_BYTE: u8 = 0x6F_u8;

const DEFAULT_EPHEMERAL_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

const DEFAULT_PRESENCE_NONCE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };

const DEFAULT_ROOT_STATIC_HEDGE_SALT_FORM: SecretFormDescriptor =
    SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };

pub(super) fn default_p384_ephemeral_sec1() -> [u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES] {
    let mut bytes = [0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    bytes[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    bytes[1..49].fill(DEFAULT_HYBRID_P384_X_BYTE);
    bytes[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(DEFAULT_HYBRID_P384_Y_BYTE);
    bytes
}

pub(super) fn build_default_ephemeral_single_use_wrapper() -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(DEFAULT_EPHEMERAL_SINGLE_USE_FORM),
        material: None,
    })
}

pub(super) fn build_default_presence_nonce_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(DEFAULT_PRESENCE_NONCE_FORM),
        material: None,
    })
}

pub(super) fn build_default_root_static_hedge_salt() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(DEFAULT_ROOT_STATIC_HEDGE_SALT_FORM),
        secret_bytes: None,
    })
}

/// Optional field overrides for [`build_pairing_stage_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStagePortParamsOverrides {
    /// Optional replacement validated [`PairingStagePlanParams`].
    pub plan_params: Option<PairingStagePlanParams>,
}

/// Builds valid [`PairingStagePortParams`].
#[must_use]
pub fn build_pairing_stage_port_params(
    overrides: PairingStagePortParamsOverrides,
) -> PairingStagePortParams {
    PairingStagePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_pairing_execution_metadata`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingExecutionMetadataOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement observed [`SettlementTierIdentifier`].
    pub observed_admission_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement inclusive minimum unspent session nonce.
    pub minimum_unspent_session_nonce: Option<u64>,
    /// Optional replacement requested [`SuiteKdfIdentifier`].
    pub requested_session_kdf: Option<SuiteKdfIdentifier>,
}

/// Builds valid [`PairingExecutionMetadata`] defaulting to `Hard`, `IntentCounter`, `MIN_PAIRING_SESSION_NONCE`, and `Kmac256`.
#[must_use]
pub fn build_pairing_execution_metadata(
    overrides: PairingExecutionMetadataOverrides,
) -> PairingExecutionMetadata {
    PairingExecutionMetadata {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        observed_admission_settlement_tier: overrides
            .observed_admission_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        minimum_unspent_session_nonce: overrides
            .minimum_unspent_session_nonce
            .unwrap_or(MIN_PAIRING_SESSION_NONCE),
        requested_session_kdf: overrides
            .requested_session_kdf
            .unwrap_or(SuiteKdfIdentifier::Kmac256),
    }
}

/// Optional field overrides for [`build_pairing_payload_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingPayloadRefusalParamsOverrides {
    /// Optional replacement [`PairingPreEffectDisposition`].
    pub disposition: Option<PairingPreEffectDisposition>,
    /// Optional replacement [`PairingPreEffectRefusalDetail`].
    pub detail: Option<PairingPreEffectRefusalDetail>,
}

/// Builds valid [`PairingPayloadRefusalParams`] defaulting to `ValueRefusal` with `ReceiptFormRefusal`.
#[must_use]
pub fn build_pairing_payload_refusal_params(
    overrides: PairingPayloadRefusalParamsOverrides,
) -> PairingPayloadRefusalParams {
    PairingPayloadRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(PairingPreEffectDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
            }),
    }
}

/// Optional field overrides for [`build_pairing_stage_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PairingStagePayloadOverrides {
    /// Optional replacement [`PairingExecutionMetadata`].
    pub metadata: Option<PairingExecutionMetadata>,
    /// Optional replacement [`PairingTranscriptContext`].
    pub transcript_context: Option<PairingTranscriptContext>,
    /// Optional replacement move-only [`PairingStageInput`].
    pub input: Option<PairingStageInput>,
}

/// Builds a valid move-only [`PairingStagePayload`] defaulting to `PairingStageInput::BootstrapPrepare`.
#[must_use]
pub fn build_pairing_stage_payload(overrides: PairingStagePayloadOverrides) -> PairingStagePayload {
    PairingStagePayload {
        metadata: overrides
            .metadata
            .unwrap_or_else(|| build_pairing_execution_metadata(Default::default())),
        transcript_context: overrides.transcript_context.unwrap_or_else(|| {
            build_pairing_transcript_context(
                PairingTranscriptContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            PairingStageInput::BootstrapPrepare(build_reader_bootstrap_input(Default::default()))
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_challenge_ciphertext_constructor_params`] and [`build_ml_kem_1024_challenge_ciphertext`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024ChallengeCiphertextConstructorParamsOverrides {
    /// Optional replacement `1_568`-byte `ML-KEM-1024` challenge ciphertext array.
    pub mlkem_ciphertext_ct: Option<[u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]>,
}

/// Builds valid [`MlKem1024ChallengeCiphertextConstructorParams`].
#[must_use]
pub fn build_ml_kem_1024_challenge_ciphertext_constructor_params(
    overrides: MlKem1024ChallengeCiphertextConstructorParamsOverrides,
) -> MlKem1024ChallengeCiphertextConstructorParams {
    MlKem1024ChallengeCiphertextConstructorParams {
        mlkem_ciphertext_ct: overrides
            .mlkem_ciphertext_ct
            .unwrap_or([DEFAULT_MLKEM_CHALLENGE_CT_BYTE; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
    }
}

/// Builds a real validated [`MlKem1024ChallengeCiphertext`] via [`MlKem1024ChallengeCiphertext::try_new`].
#[must_use]
pub fn build_ml_kem_1024_challenge_ciphertext(
    overrides: MlKem1024ChallengeCiphertextConstructorParamsOverrides,
) -> MlKem1024ChallengeCiphertext {
    MlKem1024ChallengeCiphertext::try_new(
        build_ml_kem_1024_challenge_ciphertext_constructor_params(overrides),
    )
    .expect("built MlKem1024ChallengeCiphertextConstructorParams satisfy non-zero ciphertext invariants")
}

/// Optional field overrides for [`build_ml_kem_1024_p384_challenge_ciphertext_constructor_params`] and [`build_ml_kem_1024_p384_challenge_ciphertext`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
    /// Optional replacement `1_568`-byte `ML-KEM-1024` ciphertext array.
    pub mlkem_ciphertext_ct: Option<[u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]>,
    /// Optional replacement `97`-byte uncompressed SEC1 `P-384` public key array.
    pub p384_ephemeral_public_key_sec1: Option<[u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES]>,
}

/// Builds valid [`MlKem1024P384ChallengeCiphertextConstructorParams`].
#[must_use]
pub fn build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
    overrides: MlKem1024P384ChallengeCiphertextConstructorParamsOverrides,
) -> MlKem1024P384ChallengeCiphertextConstructorParams {
    MlKem1024P384ChallengeCiphertextConstructorParams {
        mlkem_ciphertext_ct: overrides
            .mlkem_ciphertext_ct
            .unwrap_or([DEFAULT_MLKEM_CHALLENGE_CT_BYTE; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        p384_ephemeral_public_key_sec1: overrides
            .p384_ephemeral_public_key_sec1
            .unwrap_or_else(default_p384_ephemeral_sec1),
    }
}

/// Builds a real validated [`MlKem1024P384ChallengeCiphertext`] via [`MlKem1024P384ChallengeCiphertext::try_new`].
#[must_use]
pub fn build_ml_kem_1024_p384_challenge_ciphertext(
    overrides: MlKem1024P384ChallengeCiphertextConstructorParamsOverrides,
) -> MlKem1024P384ChallengeCiphertext {
    MlKem1024P384ChallengeCiphertext::try_new(
        build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(overrides),
    )
    .expect("built MlKem1024P384ChallengeCiphertextConstructorParams satisfy non-zero ML-KEM and SEC1 P-384 invariants")
}

/// Optional field overrides for [`build_scanned_qr512_bootstrap_artifact_constructor_params`] and [`build_scanned_qr512_bootstrap_artifact`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScannedQr512BootstrapArtifactConstructorParamsOverrides {
    /// Optional replacement `64`-byte QR bootstrap commitment array.
    pub qr_commitment: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
}

/// Builds valid [`ScannedQr512BootstrapArtifactConstructorParams`].
#[must_use]
pub fn build_scanned_qr512_bootstrap_artifact_constructor_params(
    overrides: ScannedQr512BootstrapArtifactConstructorParamsOverrides,
) -> ScannedQr512BootstrapArtifactConstructorParams {
    ScannedQr512BootstrapArtifactConstructorParams {
        qr_commitment: overrides
            .qr_commitment
            .unwrap_or([DEFAULT_QR_COMMITMENT_BYTE; PAIRING_COMMITMENT_BYTES]),
    }
}

/// Builds a real validated [`ScannedQr512BootstrapArtifact`] via [`ScannedQr512BootstrapArtifact::try_new`].
#[must_use]
pub fn build_scanned_qr512_bootstrap_artifact(
    overrides: ScannedQr512BootstrapArtifactConstructorParamsOverrides,
) -> ScannedQr512BootstrapArtifact {
    ScannedQr512BootstrapArtifact::try_new(
        build_scanned_qr512_bootstrap_artifact_constructor_params(overrides),
    )
    .expect("built ScannedQr512BootstrapArtifactConstructorParams satisfy non-zero QR commitment invariants")
}

/// Optional field overrides for [`build_commit_reveal_bootstrap_artifact_constructor_params`] and [`build_commit_reveal_bootstrap_artifact`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommitRevealBootstrapArtifactConstructorParamsOverrides {
    /// Optional replacement `64`-byte pre-encapsulation `cmt_R` commitment array.
    pub pre_commitment_cmt_r: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement move-only `32`-byte `Unscoped` `EphemeralPairingSecret` reveal token `r_R`.
    pub commit_reveal_token_r_r: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`CommitRevealBootstrapArtifactConstructorParams`].
#[must_use]
pub fn build_commit_reveal_bootstrap_artifact_constructor_params(
    overrides: CommitRevealBootstrapArtifactConstructorParamsOverrides,
) -> CommitRevealBootstrapArtifactConstructorParams {
    CommitRevealBootstrapArtifactConstructorParams {
        pre_commitment_cmt_r: overrides
            .pre_commitment_cmt_r
            .unwrap_or([DEFAULT_PRE_COMMITMENT_CMT_R_BYTE; PAIRING_COMMITMENT_BYTES]),
        commit_reveal_token_r_r: overrides
            .commit_reveal_token_r_r
            .unwrap_or_else(build_default_ephemeral_single_use_wrapper),
    }
}

/// Builds a real validated move-only [`CommitRevealBootstrapArtifact`] via [`CommitRevealBootstrapArtifact::try_new`].
#[must_use]
pub fn build_commit_reveal_bootstrap_artifact(
    overrides: CommitRevealBootstrapArtifactConstructorParamsOverrides,
) -> CommitRevealBootstrapArtifact {
    CommitRevealBootstrapArtifact::try_new(
        build_commit_reveal_bootstrap_artifact_constructor_params(overrides),
    )
    .expect("built CommitRevealBootstrapArtifactConstructorParams satisfy non-zero commitment and r_R token form invariants")
}

/// Optional field overrides for [`build_commit_reveal_bootstrap_artifact_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommitRevealBootstrapArtifactPartsOverrides {
    /// Optional replacement `64`-byte pre-encapsulation `cmt_R` commitment array.
    pub pre_commitment_cmt_r: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement move-only `32`-byte `Unscoped` `EphemeralPairingSecret` reveal token `r_R`.
    pub commit_reveal_token_r_r: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`CommitRevealBootstrapArtifactParts`].
#[must_use]
pub fn build_commit_reveal_bootstrap_artifact_parts(
    overrides: CommitRevealBootstrapArtifactPartsOverrides,
) -> CommitRevealBootstrapArtifactParts {
    CommitRevealBootstrapArtifactParts {
        pre_commitment_cmt_r: overrides
            .pre_commitment_cmt_r
            .unwrap_or([DEFAULT_PRE_COMMITMENT_CMT_R_BYTE; PAIRING_COMMITMENT_BYTES]),
        commit_reveal_token_r_r: overrides
            .commit_reveal_token_r_r
            .unwrap_or_else(build_default_ephemeral_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_synced_recipient_secret_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncedRecipientSecretEntryOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`EnvelopeSecretKeyProduct`].
    pub secret_key: Option<EnvelopeSecretKeyProduct>,
}

/// Builds a valid [`SyncedRecipientSecretEntry`] defaulting to `ModuleLweCat5Recipient` and `C12MpCat5Asset`.
#[must_use]
pub fn build_synced_recipient_secret_entry(
    overrides: SyncedRecipientSecretEntryOverrides,
) -> SyncedRecipientSecretEntry {
    SyncedRecipientSecretEntry {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(ParameterSetDigestView {
                    bytes: [DEFAULT_SYNCED_PARAM_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES],
                }),
            })
        }),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        secret_key: overrides.secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
    }
}
