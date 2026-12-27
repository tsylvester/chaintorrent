//! Focused inner-port helpers for `CT-KEY-COMMIT-V1` derivation, `chain-forms-port` principal & rotation-intent checks, and `submission-port` on-chain rotation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams,
    ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainIntentTranscriptFormDescriptor,
    ChainWordLayout, ContentTermsFormExpectation, EvmIdentityInputForms, HashCardFormExpectation,
    PaymentAssetFormExpectation, PqIdentityInputForms,
};
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    DerivePrincipalInput, DerivePrincipalParams, ExtractSignedIntentTranscriptInput,
    ExtractSignedIntentTranscriptParams,
};
use chain_port::ledger_views::{ChainAccountStateView, SettlementReference};
use chain_port::port::ChainProofVerificationOutcome;
use chain_port::quorum_view::QuorumVerifiedOutput;
use custody_port::error::{
    CustodyError, CustodyErrorConstructorParams, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOutput, HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentReceiptParams, KEY_COMMITMENT_DOMAIN_TAG,
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, SignatureSchemeId,
};
use submission_port::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use submission_port::declaration::SubmissionReceipt;
use submission_port::port::{
    SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortPayload,
};
use subtle::ConstantTimeEq;

use crate::error::{IdentityLifecycleError, RestoreFsmRefusal};
use crate::recovery_bundle::RecoveryBundleBindingStatus;

use super::gates::evaluate_pre_binding_gate;
use super::identifiers::RestoreQuorumBindingOutcome;
use super::interface::PreBindingGateParams;

const HASHING_PUBLIC_CEILING_BYTES: u32 = 65_536_u32;

pub(super) fn derive_child_key(
    parent_key: StageIdempotencyKey,
    label: &[u8],
    fallback_refusal: RestoreFsmRefusal,
) -> Result<StageIdempotencyKey, IdentityLifecycleError> {
    parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: parent_key.issued_at_unix_millis(),
        })
        .map_err(|_| IdentityLifecycleError::RestoreFsm(fallback_refusal))
}

pub(super) fn compute_key_commitment(
    hashing_deps: &HashingCallDeps,
    hashing_identifier: HashingIdentifier,
    stage_key: StageIdempotencyKey,
    scheme_id: SignatureSchemeId,
    public_key_bytes: &[u8],
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityLifecycleError> {
    let preimage = scheme_id
        .frame_commitment_preimage(public_key_bytes)
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;

    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: KEY_COMMITMENT_DOMAIN_TAG.to_vec(),
    })
    .map_err(|_| IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed))?;

    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: HASHING_PUBLIC_CEILING_BYTES,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: preimage,
        },
    })
    .map_err(|_| IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed))?;

    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: hashing_identifier,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .map_err(|err| IdentityLifecycleError::Hashing(Box::new(err)))?;

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(digest_product),
    } = output
    else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed,
        ));
    };

    let decoded = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;

    Ok(decoded.view.digest_bytes)
}

pub(super) fn decode_principal_bytes(
    principal: &PrincipalId,
) -> Result<(PrincipalIdFormDescriptor, Vec<u8>), IdentityLifecycleError> {
    let form = principal.form_descriptor();
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;
    let bytes = match view {
        PrincipalIdView::EvmBytes20(evm) => evm.bytes.to_vec(),
        PrincipalIdView::ProtocolBytes64(pq) => pq.bytes.to_vec(),
    };
    Ok((form, bytes))
}

pub(super) fn decode_handshake_commitment_bytes(
    commitment: &HandshakeKeyCommitment,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityLifecycleError> {
    let view = commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: commitment.form_descriptor(),
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;
    Ok(view.commitment)
}

pub(super) fn decode_pq_commitment_bytes(
    commitment: &PqKeyCommitment,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityLifecycleError> {
    let view = commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: commitment.form_descriptor(),
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;
    match view {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(initial.commitment),
        PqKeyCommitmentView::RotationGuarded(rotated) => Ok(rotated.new_commitment),
    }
}

pub(super) fn derive_principal_for_continuity(
    chain_forms_deps: &ChainFormsCallDeps,
    chain_forms_identifier: ChainFormsIdentifier,
    stage_key: StageIdempotencyKey,
    derived_principal_input: DerivePrincipalInput,
) -> Result<(PrincipalIdFormDescriptor, Vec<u8>), IdentityLifecycleError> {
    let (input_forms, expected_identity_form, expected_compatibility_form, release_form) =
        match &derived_principal_input {
            DerivePrincipalInput::EvmAccount(evm) => (
                ChainIdentityInputForms::EvmBytes20(EvmIdentityInputForms {
                    word_layout: ChainWordLayout::EvmWords256,
                    handshake_commitment_form: evm.handshake_key_commitment.form_descriptor(),
                    pq_anchor_form: evm.pq_key_commitment.form_descriptor(),
                    did_anchor_form: evm.did_document_anchor.form_descriptor(),
                }),
                ChainIdentityFormDescriptor::EvmBytes20,
                evm.compatibility_statement.form_descriptor(),
                ReleaseCompatibilitySetFormDescriptor::DualStage,
            ),
            DerivePrincipalInput::PqNativePrincipal(pq) => (
                ChainIdentityInputForms::PqBytes64Native(PqIdentityInputForms {
                    word_layout: ChainWordLayout::PqWords512,
                    pq_anchor_form: pq.pq_key_commitment.form_descriptor(),
                    did_anchor_form: pq.did_document_anchor.form_descriptor(),
                }),
                ChainIdentityFormDescriptor::PqBytes64Native,
                pq.compatibility_statement.form_descriptor(),
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
        };

    let plan_params = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: chain_forms_identifier,
        release_compatibility_form: release_form,
        expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });

    let output = call_chain_forms(
        chain_forms_deps,
        ChainFormsCallParams {
            identifier: chain_forms_identifier,
            operation_params: ChainFormsOperationParams::DerivePrincipal(DerivePrincipalParams {
                plan_params,
                input_forms,
                expected_identity_form,
                expected_compatibility_form,
            }),
        },
        ChainFormsCallPayload {
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derived_principal_input,
            )),
        },
    )
    .map_err(|err| IdentityLifecycleError::ChainForms(Box::new(err)))?;

    let ChainFormsOutput::DerivePrincipal(derived) = output else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed,
        ));
    };

    decode_principal_bytes(&derived.derived_principal)
}

pub(super) struct ExplicitRotationCheckParams<'a> {
    pub(super) chain_forms_deps: &'a ChainFormsCallDeps,
    pub(super) chain_forms_identifier: ChainFormsIdentifier,
    pub(super) submission_deps: &'a SubmissionCallDeps<'a>,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) expected_pq_anchor_commitment: &'a PqKeyCommitment,
    pub(super) active_onchain_pq_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) submission_params: Option<SubmissionCallParams>,
    pub(super) rotation_submission_payload: Option<SubmissionPortPayload>,
}

pub(super) async fn execute_explicit_rotation_onchain_first(
    params: ExplicitRotationCheckParams<'_>,
) -> Result<SubmissionReceipt, IdentityLifecycleError> {
    if params.expected_pq_anchor_commitment.form_descriptor()
        != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
    {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    }

    let decoded_pq = params
        .expected_pq_anchor_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
            )
        })?;

    let PqKeyCommitmentView::RotationGuarded(rotated) = decoded_pq else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    };

    let prev_matches = bool::from(
        rotated
            .previous_commitment
            .as_slice()
            .ct_eq(params.active_onchain_pq_commitment.as_slice()),
    );
    if rotated.explicit_rotation_nonce < 1_u64 || !prev_matches {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    }

    let (Some(sub_params), Some(mut sub_payload)) =
        (params.submission_params, params.rotation_submission_payload)
    else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    };

    let SubmissionInvocationEnvelope::Fresh(fresh) = sub_payload.envelope else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    };

    let signed_intent_form = fresh.signed_intent.form_descriptor();
    let (expected_transcript_form, release_form) = match signed_intent_form {
        SignedIntentFormDescriptor::EvmEip712 => (
            ChainIntentTranscriptFormDescriptor::EvmEip712,
            ReleaseCompatibilitySetFormDescriptor::DualStage,
        ),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => (
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
    };

    let cf_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: params.chain_forms_identifier,
        release_compatibility_form: release_form,
        expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });

    let extract_out = call_chain_forms(
        params.chain_forms_deps,
        ChainFormsCallParams {
            identifier: params.chain_forms_identifier,
            operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
                ExtractSignedIntentTranscriptParams {
                    plan_params: cf_plan,
                    accepted_signed_intent_form: signed_intent_form,
                    expected_intent_transcript_form: expected_transcript_form,
                },
            ),
        },
        ChainFormsCallPayload {
            idempotency_key: params.stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::ExtractSignedIntentTranscript(
                    ExtractSignedIntentTranscriptInput {
                        signed_intent: fresh.signed_intent,
                    },
                ),
            ),
        },
    )
    .map_err(|err| IdentityLifecycleError::ChainForms(Box::new(err)))?;

    let ChainFormsOutput::ExtractSignedIntentTranscript(extracted) = extract_out else {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    };

    if extracted.signer_summary.action_kind != IntentActionKind::RotatePqKeyCommitment {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        ));
    }

    sub_payload.envelope = SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
        signed_intent: extracted.signed_intent,
        tls_profile: fresh.tls_profile,
        sponsorship_envelope: fresh.sponsorship_envelope,
        quota_allowance: fresh.quota_allowance,
    });

    let sub_out = call_submission(params.submission_deps, sub_params, sub_payload)
        .await
        .map_err(|err| IdentityLifecycleError::Submission(Box::new(err)))?;

    match sub_out {
        SubmissionOutput::Receipt(receipt) => Ok(receipt),
        SubmissionOutput::Pending(_)
        | SubmissionOutput::Absent(_)
        | SubmissionOutput::ObservedRefusal(_) => Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        )),
    }
}

pub(super) struct QuorumBindingCheckParams<'a> {
    pub(super) verified_output: QuorumVerifiedOutput,
    pub(super) agreed_quorum_reference: &'a SettlementReference,
    pub(super) target_chain_forms: SuiteChainFormsIdentifier,
    pub(super) binding_status_at_backup: RecoveryBundleBindingStatus,
    pub(super) high_friction_pre_binding_confirmed: bool,
    pub(super) derived_principal_form: PrincipalIdFormDescriptor,
    pub(super) derived_principal_bytes: &'a [u8],
    pub(super) derived_handshake_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) derived_pq_anchor_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) fn verify_quorum_output_and_binding(
    params: QuorumBindingCheckParams<'_>,
) -> Result<(RestoreQuorumBindingOutcome, Option<ChainAccountStateView>), IdentityLifecycleError> {
    match params.verified_output {
        QuorumVerifiedOutput::AccountAndEnvelopeKeys(account_out) => {
            let account_state = account_out.account_state;
            let (onchain_principal_form, onchain_principal_bytes) =
                decode_principal_bytes(account_state.account_principal())?;
            let onchain_hs =
                decode_handshake_commitment_bytes(account_state.primary_handshake_key())?;
            let onchain_pq = decode_pq_commitment_bytes(account_state.pq_key_commitment())?;

            let principal_eq = onchain_principal_form == params.derived_principal_form
                && onchain_principal_bytes.len() == params.derived_principal_bytes.len()
                && bool::from(
                    onchain_principal_bytes
                        .as_slice()
                        .ct_eq(params.derived_principal_bytes),
                );
            let hs_eq = bool::from(
                onchain_hs
                    .as_slice()
                    .ct_eq(params.derived_handshake_commitment.as_slice()),
            );
            let pq_eq = bool::from(
                onchain_pq
                    .as_slice()
                    .ct_eq(params.derived_pq_anchor_commitment.as_slice()),
            );

            if !principal_eq || !hs_eq || !pq_eq {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::LocalContinuityFailed,
                ));
            }
            Ok((
                RestoreQuorumBindingOutcome::BoundAccount,
                Some(account_state),
            ))
        }
        QuorumVerifiedOutput::StateAndEventProofs(proofs_out) => {
            let non_inclusion_proof = match &proofs_out.verification {
                ChainProofVerificationOutcome::ChainPqBundle(bundle) => {
                    bundle.state_proofs().first()
                }
                ChainProofVerificationOutcome::BaseReceiptEvents { .. } => None,
            };
            evaluate_pre_binding_gate(PreBindingGateParams {
                target_chain_forms: params.target_chain_forms,
                binding_status_at_backup: params.binding_status_at_backup,
                quorum_reference: params.agreed_quorum_reference,
                non_inclusion_proof,
                high_friction_confirmed: params.high_friction_pre_binding_confirmed,
                xa02_presence_confirmed: true,
            })?;
            let outcome = match params.target_chain_forms {
                SuiteChainFormsIdentifier::ChainPq => {
                    RestoreQuorumBindingOutcome::UnboundConfirmedChainPq
                }
                SuiteChainFormsIdentifier::Evm => {
                    RestoreQuorumBindingOutcome::UnboundBaseDeferredFailClosed
                }
            };
            Ok((outcome, None))
        }
        QuorumVerifiedOutput::SettlementHead(_)
        | QuorumVerifiedOutput::ReferenceTierInspection(_)
        | QuorumVerifiedOutput::SingleAuthorization(_)
        | QuorumVerifiedOutput::AuthorizationBatch(_)
        | QuorumVerifiedOutput::DeploymentAndLocators(_)
        | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
        | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
        | QuorumVerifiedOutput::GrantRequestsBatch(_)
        | QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => Err(
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::QuorumPreflightHalted),
        ),
    }
}

pub(super) fn scrub_custody_error(custody_err: CustodyError) -> IdentityLifecycleError {
    let parts = custody_err.into_parts();
    drop(parts.unconsumed_inputs);
    match CustodyError::try_new(CustodyErrorConstructorParams {
        disposition: parts.disposition,
        member_identifier: parts.member_identifier,
        operation_kind: parts.operation_kind,
        cause: parts.cause,
        unconsumed_inputs: CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
            slots: CustodyUnconsumedSlotSet::Empty,
        }),
    }) {
        Ok(scrubbed) => IdentityLifecycleError::Custody(Box::new(scrubbed)),
        Err(_) => IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed),
    }
}
