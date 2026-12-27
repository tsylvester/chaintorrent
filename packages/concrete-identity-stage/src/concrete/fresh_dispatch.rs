//! Intent, wallet, identity, submission, recipient-PoP envelope, and PQ-rotation signature dispatches for `Fresh` invocations in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, StageIdempotencyKey,
};
use chain_forms_port::call::{ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams,
    ChainIntentTranscriptFormDescriptor, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use chain_forms_port::error::ChainFormsSingleUseInput;
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptParams,
};
use envelope_port::call::{
    EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput, EnvelopeCallPayload,
    call_envelope,
};
use envelope_port::port::{EnvelopeVerifyPopInput, RecipientVerifyPopInput};
use identity_port::call::call_identity;
use identity_port::declaration::{
    DidAnchorConstructionRequest, DidAnchorRecordFormDescriptor, IdentityCallPayload,
    IdentityPortInput,
};
use identity_stage_port::declaration::{
    IdentityStageOperationKind, IdentityStagePlanParameters, IdentityStageUnconsumedInputs,
};
use identity_stage_port::error::IdentityStageError;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{EnvelopePublicKeyProduct, PopStatementProduct};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::{
    DidDocumentAnchor, PinnedTlsProfileView, PqKeyCommitment, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, ReplayKeyingModeIdentifier, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView,
};
use signature_port::call::{
    SignatureCallInput, SignatureCallParams, SignatureCallPayload, call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParams, SignatureStagePlanParamsInput, VerifyingKeyConstructorParams,
    VerifyingKeyFormDescriptor, VerifyingKeyProduct, VerifyingKeyView,
};
use signature_port::port::SignatureVerifyInput;
use submission_port::call::{SubmissionCallDeps, call_submission};
use submission_port::port::{
    ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionPortPayload,
};
use wallet_port::call::{WalletCallPayload, call_wallet};
use wallet_port::declaration::{
    ValidatedWalletExecutionContextParams, WalletCustodyIsolationPosture, WalletExecutionContext,
    WalletInput, WalletOperationKind, WalletSessionBinding, WalletSessionBindingConstructorParams,
    WalletSessionBindingView,
};
use wallet_port::port::WalletInvocationEnvelope;

use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};

use super::interface::AccountLifecycleStage;

const PQ_ANCHOR_ROTATION_SIGNING_CONTEXT: &[u8] = b"chaintorrent.pq-anchor-rotation.v1";

fn project_with_intent(
    operation: IdentityStageOperationKind,
    err: IdentityLifecycleError,
    signed_intent: Option<SignedIntentProduct>,
) -> IdentityStageError {
    let unconsumed_inputs = match signed_intent {
        Some(intent) => IdentityStageUnconsumedInputs::SignedIntent(Box::new(intent)),
        None => IdentityStageUnconsumedInputs::None,
    };
    err.into_identity_stage_error(IdentityLifecycleProjectionParams {
        operation,
        unconsumed_inputs,
    })
}

pub(super) fn dispatch_chain_forms_extract_intent(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    stage_key: StageIdempotencyKey,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, IdentityStageError> {
    let op = plan_params.operation_kind();
    let (identifier, release_form, expected_transcript) = match plan_params.chain_forms() {
        SuiteChainFormsIdentifier::Evm => (
            ChainFormsIdentifier::Evm,
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        SuiteChainFormsIdentifier::ChainPq => (
            ChainFormsIdentifier::Pq,
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
    };
    let accepted_signed_intent_form = signed_intent.form_descriptor();
    let cf_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier,
        release_compatibility_form: release_form,
        expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });
    let call_params = ChainFormsCallParams {
        identifier,
        operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
            ExtractSignedIntentTranscriptParams {
                plan_params: cf_plan,
                accepted_signed_intent_form,
                expected_intent_transcript_form: expected_transcript,
            },
        ),
    };
    let payload = ChainFormsCallPayload {
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput {
                signed_intent,
            }),
        ),
    };
    match call_chain_forms(&stage.deps.chain_forms, call_params, payload) {
        Ok(ChainFormsOutput::ExtractSignedIntentTranscript(out)) => Ok(out.signed_intent),
        Ok(
            ChainFormsOutput::DerivePrincipal(_)
            | ChainFormsOutput::EncodeStatementTranscript(_)
            | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOutput::AssembleSignedIntent(_),
        ) => Err(project_with_intent(
            op,
            IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ),
            None,
        )),
        Err(cf_err) => {
            let parts = cf_err.into_parts();
            let recovered = parts
                .unconsumed_inputs
                .into_iter()
                .find_map(|item| match item {
                    ChainFormsSingleUseInput::SignedIntent(intent) => Some(intent),
                    ChainFormsSingleUseInput::BoundaryWrapper(_)
                    | ChainFormsSingleUseInput::ClaimVoucher(_) => None,
                });
            let stripped_err = chain_forms_port::error::ChainFormsError::new(
                chain_forms_port::error::ChainFormsErrorParams {
                    context: parts.context,
                    classification:
                        chain_forms_port::error::ChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: parts.disposition,
                            cause: parts.cause,
                        },
                },
            );
            Err(project_with_intent(
                op,
                IdentityLifecycleError::ChainForms(Box::new(stripped_err)),
                recovered,
            ))
        }
    }
}

pub(super) async fn dispatch_wallet_if_configured(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    execution_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, IdentityStageError> {
    if !plan_params.signing_origin().is_external_wallet() {
        return Ok(signed_intent);
    }
    let Some(wallet_params) = stage.runtime_config.wallet_params.clone() else {
        return Ok(signed_intent);
    };
    let op = plan_params.operation_kind();
    let signer_scheme = wallet_params
        .plan_params
        .allowed_signing_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(SignatureSchemeId::Secp256k1);
    let session_binding =
        match WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
            form_descriptor: wallet_params.plan_params.expected_session_form(),
            view: WalletSessionBindingView {
                wallet_identifier: wallet_params.identifier,
                active_chain_id: wallet_params.plan_params.target_chain_id().clone(),
                active_account: wallet_params.plan_params.expected_signer_account().clone(),
                signing_protocol: wallet_params.plan_params.expected_signing_protocol(),
                signer_scheme,
                signer_key_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
                isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
            },
        }) {
            Ok(binding) => binding,
            Err(_) => {
                return Err(project_with_intent(
                    op,
                    IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    ),
                    Some(signed_intent),
                ));
            }
        };
    let payload = WalletCallPayload {
        execution_context: WalletExecutionContext::from_execution_key(
            ValidatedWalletExecutionContextParams {
                execution_key,
                input_fingerprint,
            },
        ),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::InspectActiveSession,
            session_binding,
            signing_request: None,
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: None,
            session_auth_token: None,
        }),
    };
    match call_wallet(&stage.deps.wallet, wallet_params, payload).await {
        Ok(_) => Ok(signed_intent),
        Err(wallet_err) => Err(project_with_intent(
            op,
            IdentityLifecycleError::Wallet(Box::new(wallet_err)),
            Some(signed_intent),
        )),
    }
}

pub(super) async fn dispatch_identity_if_configured(
    stage: &AccountLifecycleStage,
    operation: IdentityStageOperationKind,
    stage_key: StageIdempotencyKey,
    principal_id: PrincipalId,
    did_document_anchor: DidDocumentAnchor,
    pq_anchor_commitment: PqKeyCommitment,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, IdentityStageError> {
    let Some(identity_params) = stage.runtime_config.identity_params else {
        return Ok(signed_intent);
    };
    let did_record_form = match identity_params.plan_params.chain_forms {
        SuiteChainFormsIdentifier::Evm => DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
        SuiteChainFormsIdentifier::ChainPq => DidAnchorRecordFormDescriptor::ChainPqOnChainDigest,
    };
    let payload = IdentityCallPayload {
        idempotency_key: stage_key,
        input: IdentityPortInput::ConstructDid(DidAnchorConstructionRequest {
            did_record_form,
            principal_id,
            did_document_anchor,
            pq_anchor_commitment,
            envelope_public_key: stage
                .runtime_config
                .resume_defaults
                .envelope_public_key
                .clone(),
        }),
    };
    match call_identity(&stage.deps.identity, identity_params, payload).await {
        Ok(_) => Ok(signed_intent),
        Err(id_err) => Err(project_with_intent(
            operation,
            IdentityLifecycleError::Identity(Box::new(id_err)),
            Some(signed_intent),
        )),
    }
}

pub(super) async fn dispatch_submission_if_configured(
    stage: &AccountLifecycleStage,
    operation: IdentityStageOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    active_fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    signed_intent: SignedIntentProduct,
) -> Result<(), IdentityStageError> {
    let Some(submission_params) = stage.runtime_config.submission_params.clone() else {
        drop(signed_intent);
        return Ok(());
    };
    let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
            primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
            fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
            cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
            peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            classical_only_ecdhe_enabled: false,
            kyber_draft_enabled: false,
            fips203_ek_validation_required: true,
            hedged_encapsulation_rng_required: true,
            zero_rtt_early_data_enabled: false,
            pinned_peer_scheme: SignatureSchemeId::MlDsa87,
            pinned_mldsa87_key_commitment: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .map_err(|_| {
        project_with_intent(
            operation,
            IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ),
            None,
        )
    })?;
    let members: BTreeMap<_, &dyn ISubmissionPort> = stage
        .deps
        .submission_members
        .iter()
        .map(|(id, port)| (*id, port.as_ref()))
        .collect();
    let sub_deps = SubmissionCallDeps { members };
    let payload = SubmissionPortPayload {
        idempotency_key: execution_key,
        fencing_token: Some(active_fencing_token),
        input_fingerprint: Some(input_fingerprint),
        envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
            signed_intent,
            tls_profile,
            sponsorship_envelope: None,
            quota_allowance: None,
        }),
    };
    match call_submission(&sub_deps, submission_params, payload).await {
        Ok(_) => Ok(()),
        Err(sub_err) => {
            let split = sub_err.into_recovery_split();
            Err(project_with_intent(
                operation,
                IdentityLifecycleError::Submission(Box::new(split.error_without_input)),
                split.unconsumed_signed_intent,
            ))
        }
    }
}

pub(super) async fn dispatch_envelope_verify_pop_if_configured(
    stage: &AccountLifecycleStage,
    operation: IdentityStageOperationKind,
    stage_key: StageIdempotencyKey,
    principal: &PrincipalId,
    envelope_public_key: &EnvelopePublicKeyProduct,
    pop_statement: &PopStatementProduct,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, IdentityStageError> {
    let Some(envelope_params) = stage.runtime_config.envelope_params else {
        return Ok(signed_intent);
    };
    let payload = EnvelopeCallPayload {
        idempotency_key: stage_key,
        invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::VerifyPop(
            EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
                recipient_public_key: envelope_public_key.clone(),
                pop_statement: pop_statement.clone(),
                compatibility_suite: stage.runtime_config.resume_defaults.suite.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: stage
                    .runtime_config
                    .resume_defaults
                    .handshake_key_commitment
                    .clone(),
            }),
        ))),
    };
    match call_envelope(&stage.deps.envelope, envelope_params, payload).await {
        Ok(EnvelopeCallOutput::VerifyPop(_)) => Ok(signed_intent),
        Ok(
            EnvelopeCallOutput::GenerateKeys(_)
            | EnvelopeCallOutput::Wrap(_)
            | EnvelopeCallOutput::Unwrap(_),
        ) => Err(project_with_intent(
            operation,
            IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ),
            Some(signed_intent),
        )),
        Err(env_err) => Err(project_with_intent(
            operation,
            IdentityLifecycleError::Envelope(Box::new(env_err)),
            Some(signed_intent),
        )),
    }
}

pub(super) async fn dispatch_signature_verify_pq_rotation(
    stage: &AccountLifecycleStage,
    execution_key: ExecutionStageIdempotencyKey,
    next_pq_key_commitment: &PqKeyCommitment,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, IdentityStageError> {
    let op = IdentityStageOperationKind::RotatePqKeyCommitment;
    let decoded = match next_pq_key_commitment.decode_receipt(PqKeyCommitmentReceiptParams {
        accepted_form: next_pq_key_commitment.form_descriptor(),
    }) {
        Ok(view) => view,
        Err(_) => {
            return Err(project_with_intent(
                op,
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                ),
                Some(signed_intent),
            ));
        }
    };
    let PqKeyCommitmentView::RotationGuarded(rot_view) = decoded else {
        return Err(project_with_intent(
            op,
            IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
            ),
            Some(signed_intent),
        ));
    };

    let mut message_bytes = Vec::with_capacity(
        BYTES64_IDENTIFIER_BYTES
            .saturating_mul(2_usize)
            .saturating_add(8_usize),
    );
    message_bytes.extend_from_slice(&rot_view.previous_commitment);
    message_bytes.extend_from_slice(&rot_view.new_commitment);
    message_bytes.extend_from_slice(&rot_view.explicit_rotation_nonce.to_le_bytes());

    let verifying_key = match VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        view: VerifyingKeyView {
            scheme_id: SignatureSchemeId::MlDsa87,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            key_commitment: rot_view.previous_commitment,
            composite_component_commitments: None,
            public_key_bytes: rot_view.authorizing_mldsa87_public_key,
        },
    }) {
        Ok(vk) => vk,
        Err(_) => {
            return Err(project_with_intent(
                op,
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                ),
                Some(signed_intent),
            ));
        }
    };
    let message = match SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
        view: SignatureMessageView {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: PQ_ANCHOR_ROTATION_SIGNING_CONTEXT.to_vec(),
            replay_binding: SignatureReplayBinding::ExplicitRotationCounter(
                rot_view.explicit_rotation_nonce,
            ),
            message_bytes,
        },
    }) {
        Ok(msg) => msg,
        Err(_) => {
            return Err(project_with_intent(
                op,
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                ),
                Some(signed_intent),
            ));
        }
    };
    let signature = match DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: DigitalSignatureFormDescriptor::MlDsa87,
        view: DigitalSignatureView {
            scheme_id: SignatureSchemeId::MlDsa87,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            signer_key_commitment: rot_view.previous_commitment,
            signature_bytes: rot_view.mldsa87_self_signature,
        },
    }) {
        Ok(sig) => sig,
        Err(_) => {
            return Err(project_with_intent(
                op,
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                ),
                Some(signed_intent),
            ));
        }
    };
    let sig_plan = match SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
        operation: SignatureOperationKind::Verify,
        layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        context_policy: SignatureContextPolicy::RequiredNonEmpty,
        declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
        required_replay_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
        disallowed_component_commitments: BTreeSet::new(),
    }) {
        Ok(plan) => plan,
        Err(_) => {
            return Err(project_with_intent(
                op,
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                ),
                Some(signed_intent),
            ));
        }
    };

    match call_signature(
        &stage.deps.signature,
        SignatureCallParams {
            identifier: SignatureIdentifier::MlDsa87,
            plan_params: sig_plan,
        },
        SignatureCallPayload {
            idempotency_key: execution_key,
            input: SignatureCallInput::Verify(SignatureVerifyInput {
                verifying_key,
                message,
                signature,
            }),
        },
    )
    .await
    {
        Ok(_) => Ok(signed_intent),
        Err(mut sig_err) => {
            let _ = sig_err.take_unconsumed_signing_material();
            Err(project_with_intent(
                op,
                IdentityLifecycleError::Signature(Box::new(sig_err)),
                Some(signed_intent),
            ))
        }
    }
}
