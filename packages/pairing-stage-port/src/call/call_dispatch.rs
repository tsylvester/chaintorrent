//! Secret-free `Debug` for [`PairingStageCallDeps`] and the sole `pairing-stage-port` family call entrypoint [`invoke_pairing_stage`] with direct `tracing` span/event observability.

use std::fmt::{self, Debug, Formatter, Write};

use tracing::Instrument;

use crate::error::{PairingPreEffectDisposition, PairingPreEffectRefusalDetail, PairingStageError};
use crate::port::{
    PairingPayloadRefusalParams, PairingStageCallFuture, PairingStageOutput, PairingStagePayload,
    PairingStagePortParams,
};

use super::interface::{PairingStageCallDeps, PairingStageCallFn, PairingStageCallParams};

impl Debug for PairingStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("PairingStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

struct CallDurationTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallDurationTimer {
    fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

fn emit_ok_outcome(duration_micros: u64, output: &PairingStageOutput) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        output_kind = output.kind().name(),
        output_session_form = output.session_form().name(),
        output_slot = output.output_slot().name(),
    );
}

fn emit_error_outcome(duration_micros: u64, error: &PairingStageError) {
    let refusal_kind = error
        .refusal_detail()
        .map_or("opaque_member_source", |detail| detail.kind().name());
    tracing::error!(
        outcome = "error",
        duration_micros = duration_micros,
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        recoverable_inputs_kind = error.recoverable_inputs_kind().name(),
        refusal_kind = refusal_kind,
    );
}

/// Sole runtime entrypoint into the cohesive in-process `pairing-stage-port` family (`IW-05`, `XA-02`, `X33`), dispatching by closed [`crate::declaration::PairingStageIdentifier`], instrumenting every invocation in a secret-free `tracing` span without holding `!Send` guards across `.await`, and returning unconsumed single-use pairing inputs intact by move on unselected-identifier refusal.
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, X33, BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: PairingStageCallDeps formats secret-free Debug metadata, PairingStageCallParams orders deterministically under Ord and BTreeSet, and invoke_pairing_stage refuses an unselected identifier fail-closed with whole-error ValueRefusal equality while returning unconsumed single-use inputs intact by move.
/// // Arrange: an empty PairingStageCallDeps table, BootstrapPrepare and ChallengeEncapsulate Q17g call params, and a ChallengeEncapsulate payload constructed purely through production APIs carrying sentinel hedged wrap coins.
/// // Act: format deps via Debug, collect both PairingStageCallParams into BTreeSet, poll invoke_pairing_stage(&deps, params, payload), and extract unconsumed single-use inputs by move.
/// // Assert: Debug text equals "PairingStageCallDeps { members: [] }", BTreeSet orders BootstrapPrepare before ChallengeEncapsulate, invoke_pairing_stage equals expected whole PairingStageError, and recovered HedgedCoins decodes intact to the sentinel coin bytes.
/// use std::collections::BTreeSet;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use pairing_stage_port::call::{
///     PairingStageCallDeps, PairingStageCallParams, PairingStageMemberMap, invoke_pairing_stage,
/// };
/// use pairing_stage_port::declaration::{
///     HedgedCoinsRecovery, MIN_PAIRING_SESSION_NONCE, PAIRING_COMMITMENT_BYTES,
///     PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingKemSuite,
///     PairingRecoverableSingleUseInputs, PairingSasConfirmationFormDescriptor,
///     PairingSessionFormDescriptor, PairingStageIdentifier, PairingStagePlanParams,
///     PairingStagePlanParamsConstructorParams, PairingTranscriptContext,
///     PairingTranscriptContextConstructorParams, RecipientDeliverySecretForm,
///     VerifiedAdmissionSettlementTier,
/// };
/// use pairing_stage_port::error::{
///     PairingPreEffectDisposition, PairingPreEffectRefusalDetail, PairingPreEffectRefusalParams,
///     PairingStageError,
/// };
/// use pairing_stage_port::port::{
///     PairingExecutionMetadata, PairingStageInput, PairingStagePayload, RootChallengeInput,
/// };
/// use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
///     EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
///     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, MlKem1024PairwisePublicKeyView,
///     MlKem1024PairwiseWrapCoinsView, PairwiseDeviceBindingPopView, PopStatementFormDescriptor,
///     PopStatementProduct, PopStatementProductConstructorParams, PopStatementView,
///     WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams,
///     WrapCoinsProductReceiptParams, WrapCoinsView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView,
///     InitialPqKeyCommitmentView, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
///     PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
///     ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
///
/// // Arrange
/// let deps = PairingStageCallDeps {
///     members: PairingStageMemberMap::new(),
/// };
/// let bootstrap_plan = PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form:
///         PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     session_form: PairingSessionFormDescriptor::ReaderBootstrapPrepare,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///     synced_recipient_secret_forms: BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5]),
/// })?;
/// let challenge_plan = PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form:
///         PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///     synced_recipient_secret_forms: BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5]),
/// })?;
/// let bootstrap_params = PairingStageCallParams {
///     identifier: PairingStageIdentifier::Q17g,
///     plan_params: bootstrap_plan,
/// };
/// let params = PairingStageCallParams {
///     identifier: PairingStageIdentifier::Q17g,
///     plan_params: challenge_plan,
/// };
/// let execution_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let transcript_context =
///     PairingTranscriptContext::try_new(PairingTranscriptContextConstructorParams {
///         execution_key,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         admission_tx_digest: [0x33_u8; PAIRING_COMMITMENT_BYTES],
///         observed_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///         explicit_session_nonce: MIN_PAIRING_SESSION_NONCE,
///     })?;
/// let principal_id = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let reader_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let reader_commit = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x55_u8; PAIRING_COMMITMENT_BYTES],
///     },
/// })?;
/// let root_commit = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x66_u8; PAIRING_COMMITMENT_BYTES],
///     },
/// })?;
/// let ephemeral_pk = EnvelopePublicKeyProduct::try_new(
///     EnvelopePublicKeyProductConstructorParams {
///         form_descriptor: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
///             MlKem1024PairwisePublicKeyView {
///                 reader_pq_key_commitment: reader_pq.clone(),
///                 encapsulation_key_ek: vec![0x01_u8; FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES],
///             },
///         ),
///     },
/// )?;
/// let pop = PopStatementProduct::try_new(PopStatementProductConstructorParams {
///     form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
///     view: PopStatementView::MlKem1024PairwiseDeviceBinding(PairwiseDeviceBindingPopView {
///         reader_pq_key_commitment: reader_pq.clone(),
///         ephemeral_public_key_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///         session_commitment_digest: [0x88_u8; PAIRING_COMMITMENT_BYTES],
///         reader_mldsa87_signature: vec![0x99_u8; ML_DSA_87_SIGNATURE_BYTES],
///     }),
/// })?;
/// let hedge_salt = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: PAIRING_COMMITMENT_BYTES,
///     },
///     secret_bytes: vec![0xAA_u8; PAIRING_COMMITMENT_BYTES],
/// })?;
/// let make_coins = || -> Result<WrapCoinsProduct, Box<dyn std::error::Error>> {
///     let coin_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///             declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
///         },
///         secret_bytes: b"DOCTEST_HEDGED_COIN_SENTINEL_32B".to_vec(),
///     })?;
///     Ok(WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///         form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///             transcript_digest: [0xBB_u8; PAIRING_COMMITMENT_BYTES],
///             hedged_mlkem_coin_m: coin_secret,
///         }),
///     })?)
/// };
/// let expected_error = PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
///     disposition: PairingPreEffectDisposition::ValueRefusal,
///     detail: PairingPreEffectRefusalDetail::UnselectedIdentifier {
///         identifier: PairingStageIdentifier::Q17g,
///     },
///     recoverable_inputs: PairingRecoverableSingleUseInputs::HedgedCoins(HedgedCoinsRecovery {
///         hedged_wrap_coins: make_coins()?,
///     }),
/// });
/// let payload = PairingStagePayload {
///     metadata: PairingExecutionMetadata {
///         execution_key,
///         observed_admission_settlement_tier: SettlementTierIdentifier::Hard,
///         replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         minimum_unspent_session_nonce: MIN_PAIRING_SESSION_NONCE,
///         requested_session_kdf: SuiteKdfIdentifier::Kmac256,
///     },
///     transcript_context,
///     input: PairingStageInput::ChallengeEncapsulate(RootChallengeInput {
///         kem_suite: PairingKemSuite::PureMlKem1024,
///         sas_confirmation_form:
///             PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///         principal_id,
///         identity_pq_anchor: reader_pq,
///         reader_device_commitment: reader_commit,
///         root_device_commitment: root_commit,
///         reader_pre_commitment: [0x88_u8; PAIRING_COMMITMENT_BYTES],
///         reader_ephemeral_public_key: ephemeral_pk,
///         device_binding_pop: pop,
///         root_static_hedge_salt: hedge_salt,
///         hedged_wrap_coins: make_coins()?,
///     }),
/// };
///
/// // Act
/// let deps_debug = format!("{deps:?}");
/// let ordered_params: Vec<PairingStageCallParams> =
///     BTreeSet::from([params.clone(), bootstrap_params.clone()])
///         .into_iter()
///         .collect();
/// let mut fut = invoke_pairing_stage(&deps, params.clone(), payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("unselected-identifier future resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(deps_debug, "PairingStageCallDeps { members: [] }");
/// assert!(bootstrap_params < params);
/// assert_eq!(ordered_params, vec![bootstrap_params, params]);
/// let err = outcome.expect_err("empty member table refuses dispatch");
/// assert_eq!(err, expected_error);
/// let recovered = err.into_recoverable_single_use_inputs();
/// let PairingRecoverableSingleUseInputs::HedgedCoins(HedgedCoinsRecovery { hedged_wrap_coins }) =
///     recovered
/// else {
///     panic!("expected HedgedCoins single-use recovery");
/// };
/// let decoded = hedged_wrap_coins.decode_receipt(WrapCoinsProductReceiptParams {
///     accepted_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
/// })?;
/// let WrapCoinsView::MlKem1024PairwiseSecretSync(coins_view) = decoded else {
///     panic!("expected MlKem1024PairwiseSecretSync view");
/// };
/// assert_eq!(
///     coins_view.hedged_mlkem_coin_m.expose_secret_bytes(),
///     b"DOCTEST_HEDGED_COIN_SENTINEL_32B"
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn invoke_pairing_stage<'a>(
    deps: &'a PairingStageCallDeps,
    params: PairingStageCallParams,
    payload: PairingStagePayload,
) -> PairingStageCallFuture<'a> {
    let execution_key = payload.metadata.execution_key;
    let execution_scope = execution_key.execution_scope_kind().name();
    let issued_at_unix_millis = execution_key.issued_at_unix_millis();
    let correlation_id_hex = encode_lowercase_hex(execution_key.correlation_id());
    let stage_identity_digest_hex = encode_lowercase_hex(execution_key.stage_identity_digest());
    let member_identifier = params.identifier.name();
    let kem_suite = params.plan_params.kem_suite().name();
    let commit_reveal_form = params.plan_params.commit_reveal_form().name();
    let sas_confirmation_form = params.plan_params.sas_confirmation_form().name();
    let session_form = params.plan_params.session_form().name();

    let span = tracing::info_span!(
        "pairing_stage_call",
        execution_scope = execution_scope,
        issued_at_unix_millis = issued_at_unix_millis,
        correlation_id = correlation_id_hex.as_str(),
        stage_identity_digest = stage_identity_digest_hex.as_str(),
        member_identifier = member_identifier,
        kem_suite = kem_suite,
        commit_reveal_form = commit_reveal_form,
        sas_confirmation_form = sas_confirmation_form,
        session_form = session_form,
    );

    let fut = async move {
        let timer = CallDurationTimer::start();
        let Some(member) = deps.members.get(&params.identifier) else {
            let error = payload.into_pre_effect_refusal_error(PairingPayloadRefusalParams {
                disposition: PairingPreEffectDisposition::ValueRefusal,
                detail: PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
            });
            emit_error_outcome(timer.elapsed_micros(), &error);
            return Err(error);
        };

        let result = member
            .invoke(
                PairingStagePortParams {
                    plan_params: params.plan_params,
                },
                payload,
            )
            .await;

        let duration_micros = timer.elapsed_micros();
        match &result {
            Ok(output) => emit_ok_outcome(duration_micros, output),
            Err(error) => emit_error_outcome(duration_micros, error),
        }
        result
    }
    .instrument(span);

    Box::pin(fut)
}

const _: PairingStageCallFn = invoke_pairing_stage;
