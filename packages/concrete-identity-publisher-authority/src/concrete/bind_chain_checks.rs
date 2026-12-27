//! `call_chain` on-chain explicit-publisher authority verification helpers for [`super::bind_publisher`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::call::{
    ChainCallInput, ChainCallOutput, ChainCallParams, ChainCallPayload, ChainInvocationEnvelope,
    call_chain,
};
use chain_port::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation, ChainStagePlanParams,
    ChainStagePlanParamsConstructorParams, CurrentSettlementReferenceInputForms,
    ReadAccountAndEnvelopeKeysInputForms,
};
use chain_port::error::ChainDisposition;
use chain_port::ledger_views::{
    ChainIdentifier, ChainPqMultiRootHeaderParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference,
    SettlementReferenceConstructorParams,
};
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
    PublisherAuthorityBindingRequest,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView,
};

use crate::error::{AuthorityBindingRejectionReason, PublisherAuthorityIdentityCause};

use super::bind_chain_forms::{
    AuthorityErrContext, authority_err, verify_recipient_pop_via_chain_forms,
};
use super::did_checks::member_identity_error;
use super::interface::PublisherAuthorityIdentityConcrete;
use super::pq_and_envelope::{DecodedEnvelopePk, VerifiedPqAnchor};

pub(super) type ChainCheckReturn = Result<(), IdentityError>;

fn build_chain_plan_params(
    endpoint_decl: &ChainMemberDeclaration,
    chain_id: ChainIdentifier,
    operation: ChainOperation,
    min_tier: SettlementTierIdentifier,
) -> Option<ChainStagePlanParams> {
    let release_form = match chain_id {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    ChainStagePlanParams::try_new(ChainStagePlanParamsConstructorParams {
        operation,
        expected_chain: chain_id,
        expected_chain_forms: chain_id.chain_forms_identifier(),
        required_access_scope: endpoint_decl.access_scope().clone(),
        release_compatibility_form: release_form,
        minimum_settlement_tier: min_tier,
        is_priced_deployment: false,
        observation_correlation_scope: None,
        expected_hash_card_form: None,
        expected_content_terms_form: None,
        expected_verifier_form: None,
        expected_payment_asset_form: None,
        expected_archive_envelope_form: None,
    })
    .ok()
}

fn build_initial_observation_context(
    chain_id: ChainIdentifier,
    chain_id_number: u64,
    min_tier: SettlementTierIdentifier,
    idempotency_key: StageIdempotencyKey,
) -> Option<ChainReadObservationContext> {
    let observed_ms = idempotency_key.issued_at_unix_millis().max(1_000);
    let block_ts = (observed_ms / 1_000).max(1);
    let header_roots = match chain_id {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [0x01_u8; 32],
                state_root: [0x02_u8; 32],
            })
            .ok()?
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [0x01_u8; 64],
                    state_root_64b: [0x02_u8; 64],
                    ancestry_mmr_root_64b: [0x03_u8; 64],
                    receipts_root_64b: [0x04_u8; 64],
                    tx_envelope_root_64b: [0x05_u8; 64],
                    witness_root_64b: [0x06_u8; 64],
                    validators_hash_64b: [0x07_u8; 64],
                    next_validators_hash_64b: [0x08_u8; 64],
                },
            )),
        )
        .ok()?,
    };
    let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
        chain_identifier: chain_id,
        chain_id_number,
        block_height: 1,
        settlement_tier: min_tier,
        block_timestamp_unix_seconds: block_ts,
        header_roots,
    })
    .ok()?;
    ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
        settlement_reference: reference,
        observed_at_unix_millis: observed_ms,
        stage_idempotency_key: None,
        fencing_token: None,
        input_fingerprint: None,
    })
    .ok()
}

fn map_chain_error_disposition(disposition: ChainDisposition) -> IdentityRecoverableDisposition {
    match disposition {
        ChainDisposition::ValueRefusal => IdentityRecoverableDisposition::ValueRefusal,
        ChainDisposition::PreEffectFailure
        | ChainDisposition::SettledPostEffectFailure
        | ChainDisposition::AmbiguousInFlightFailure => {
            IdentityRecoverableDisposition::PreEffectFailure
        }
    }
}

pub(super) async fn verify_pop_and_on_chain_authority(
    concrete: &PublisherAuthorityIdentityConcrete,
    chain_forms: SuiteChainFormsIdentifier,
    idempotency_key: StageIdempotencyKey,
    request: &PublisherAuthorityBindingRequest,
    decoded_pk: &DecodedEnvelopePk,
    verified_pq: &VerifiedPqAnchor,
    envelope_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
) -> ChainCheckReturn {
    let op = IdentityOperationKind::BindPublisherAuthority;
    let principal_form = request.principal_id.form_descriptor();
    let pk_form = request.envelope_public_key.form_descriptor();
    let pop_form = request.pop_statement.form_descriptor();
    let err_ctx = AuthorityErrContext {
        idempotency_key,
        chain_forms,
        principal_form,
        pk_form,
        pop_form,
    };

    let chain_id = match chain_forms {
        SuiteChainFormsIdentifier::Evm => ChainIdentifier::Base,
        SuiteChainFormsIdentifier::ChainPq => ChainIdentifier::ChainPq,
    };
    let chain_forms_id = ChainFormsIdentifier::from_suite_chain_forms(chain_forms);
    let endpoint_decl = concrete
        .deps
        .chain_call_deps
        .endpoint_declaration(chain_id, concrete.params.chain_endpoint_ordinal)
        .ok_or_else(|| {
            authority_err(
                err_ctx,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoverableDisposition::PreEffectFailure,
                IdentityRecoveryAction::SelectAdmittedIdentityMember,
                AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            )
        })?;

    verify_recipient_pop_via_chain_forms(
        concrete,
        endpoint_decl,
        chain_forms,
        idempotency_key,
        request,
        decoded_pk,
        verified_pq,
    )?;

    let caip2_chain_id = endpoint_decl
        .service_capabilities()
        .caip2_chain_id()
        .clone();
    let ref_plan = build_chain_plan_params(
        endpoint_decl,
        chain_id,
        ChainOperation::CurrentSettlementReference,
        concrete.params.minimum_chain_settlement_tier,
    )
    .ok_or_else(|| {
        authority_err(
            err_ctx,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
        )
    })?;
    let init_obs = build_initial_observation_context(
        chain_id,
        caip2_chain_id.chain_id(),
        concrete.params.minimum_chain_settlement_tier,
        idempotency_key,
    )
    .ok_or_else(|| {
        authority_err(
            err_ctx,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
        )
    })?;

    let ref_output = call_chain(
        &concrete.deps.chain_call_deps,
        ChainCallParams {
            identifier: chain_id,
            endpoint_ordinal: concrete.params.chain_endpoint_ordinal,
            plan_params: ref_plan,
            input_forms: ChainInputForms::CurrentSettlementReference(
                CurrentSettlementReferenceInputForms {
                    chain_identifier: chain_id,
                    word_layout: chain_id.word_layout(),
                    target_settlement_tier: concrete.params.minimum_chain_settlement_tier,
                },
            ),
        },
        ChainCallPayload {
            observation_context: init_obs,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::CurrentSettlementReference {
                    target_tier: concrete.params.minimum_chain_settlement_tier,
                },
            )),
        },
    )
    .await
    .map_err(|chain_err| {
        member_identity_error(
            op,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            Some(idempotency_key),
            map_chain_error_disposition(chain_err.disposition()),
            PublisherAuthorityIdentityCause::Ledger {
                operation: ChainOperation::CurrentSettlementReference,
                source: Box::new(chain_err),
            },
        )
    })?;

    let live_reference = match ref_output {
        ChainCallOutput::CurrentSettlementReference(out) => out.reference,
        ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_) => {
            return Err(authority_err(
                err_ctx,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoverableDisposition::PreEffectFailure,
                IdentityRecoveryAction::InspectMemberDiagnostic,
                AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            ));
        }
    };

    let read_plan = build_chain_plan_params(
        endpoint_decl,
        chain_id,
        ChainOperation::ReadAccountAndEnvelopeKeys,
        concrete.params.minimum_chain_settlement_tier,
    )
    .ok_or_else(|| {
        authority_err(
            err_ctx,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
        )
    })?;

    let live_obs_ms = live_reference
        .block_timestamp_unix_seconds()
        .saturating_mul(1_000)
        .max(idempotency_key.issued_at_unix_millis());
    let live_obs =
        ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
            settlement_reference: live_reference,
            observed_at_unix_millis: live_obs_ms,
            stage_idempotency_key: None,
            fencing_token: None,
            input_fingerprint: None,
        })
        .map_err(|_| {
            authority_err(
                err_ctx,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoverableDisposition::PreEffectFailure,
                IdentityRecoveryAction::InspectMemberDiagnostic,
                AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            )
        })?;

    let acct_output = call_chain(
        &concrete.deps.chain_call_deps,
        ChainCallParams {
            identifier: chain_id,
            endpoint_ordinal: concrete.params.chain_endpoint_ordinal,
            plan_params: read_plan,
            input_forms: ChainInputForms::ReadAccountAndEnvelopeKeys(
                ReadAccountAndEnvelopeKeysInputForms {
                    chain_identifier: chain_id,
                    identity_form: chain_forms_id.identity_form(),
                    account_principal_form: principal_form,
                    handshake_key_form: request.handshake_key_commitment.form_descriptor(),
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    envelope_public_key_form: pk_form,
                    pop_statement_form: pop_form,
                },
            ),
        },
        ChainCallPayload {
            observation_context: live_obs,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::ReadAccountAndEnvelopeKeys {
                    suite_filter: Some(decoded_pk.suite_id.clone()),
                    reference: live_reference,
                    account_principal: request.principal_id.clone(),
                },
            )),
        },
    )
    .await
    .map_err(|chain_err| {
        member_identity_error(
            op,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            Some(idempotency_key),
            map_chain_error_disposition(chain_err.disposition()),
            PublisherAuthorityIdentityCause::Ledger {
                operation: ChainOperation::ReadAccountAndEnvelopeKeys,
                source: Box::new(chain_err),
            },
        )
    })?;

    let account_state = match acct_output {
        ChainCallOutput::ReadAccountAndEnvelopeKeys(out) => out.account_state,
        ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_) => {
            return Err(authority_err(
                err_ctx,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoverableDisposition::PreEffectFailure,
                IdentityRecoveryAction::InspectMemberDiagnostic,
                AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            ));
        }
    };

    let on_chain_pq_decoded = account_state
        .pq_key_commitment()
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: account_state.pq_key_commitment().form_descriptor(),
        })
        .map_err(|key_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::KeyCommitment(
                    key_err,
                )),
            )
        })?;
    let on_chain_pq_commit = match on_chain_pq_decoded {
        PqKeyCommitmentView::InitialAnchor(v) => v.commitment,
        PqKeyCommitmentView::RotationGuarded(v) => v.new_commitment,
    };
    let pq_matches = on_chain_pq_commit == verified_pq.active_commitment
        || verified_pq
            .previous_commitment
            .is_some_and(|prev| prev == on_chain_pq_commit);

    let envelope_key_matches = account_state.registered_envelope_keys().iter().any(|rec| {
        rec.compatibility_suite_id() == &decoded_pk.suite_id
            && rec.public_key().form_descriptor() == pk_form
            && rec.verified_pop_form() == pop_form
            && rec.public_key_digest() == &envelope_public_key_digest
    });

    if account_state.account_principal() != &request.principal_id
        || !pq_matches
        || !envelope_key_matches
    {
        return Err(authority_err(
            err_ctx,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
        ));
    }

    Ok(())
}
