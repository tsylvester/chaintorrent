//! Check 7 (`FreshProfileRootRecovery`) for [`super::contract_runner`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentConstructorParamsOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyOperationKind, CustodyRecoveryMode, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyDisposition, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope, CustodyReadQuery,
    PersistEntitlementEnvelopeRequestOverrides, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, RecoveredEntitlementEnvelope,
    build_persist_entitlement_envelope_request,
};

use super::contract_helpers::{
    ExpectedRefusalSpec, checked_inc_u32, contract_key, invoke_expect_refusal, invoke_ok,
    make_secret, plan_for_declaration, prepare_subject,
};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractParams, CustodySubstituteState,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_fresh_profile_root_recovery(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::FreshProfileRootRecovery;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let recover_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::RecoverRootFromHolderSeed,
        check,
    )?;
    let read_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ReadCustodiedMaterial,
        check,
    )?;
    let mut cases = 0_u32;

    let sample_env = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let recovered_env = RecoveredEntitlementEnvelope {
        entitlement_id: sample_env.entitlement_id.clone(),
        interval_index: sample_env.interval_index.clone(),
        parameter_set_digest: sample_env.parameter_set_digest.clone(),
        envelope: sample_env.envelope.clone(),
    };
    let principal_a = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x71_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
    })?;
    let principal_b = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x72_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
    })?;
    let handshake =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides::default());
    let pq_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default());
    let Some(seed_a) = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        0x71,
    ) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
        });
    };

    let CustodyFamilyOutput::RecoverRootFromHolderSeed(rec_resp) = invoke_ok(
        &subject,
        check,
        recover_plan,
        contract_key(
            params.seed,
            701,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::RecoverRootFromHolderSeed(
            Box::new(RecoverRootFromHolderSeedRequest {
                recovery_mode: CustodyRecoveryMode::PreserveBindings,
                holder_seed: seed_a,
                publisher_derivation_seed: None,
                expected_principal: principal_a,
                signing_scheme: SignatureSchemeId::MlDsa87,
                expected_handshake_commitment: handshake.clone(),
                expected_pq_anchor_commitment: pq_anchor.clone(),
                target_envelope_algebras: BTreeSet::from([RecipientEnvelopeAlgebra::ModuleLweCat5]),
                chain_recovered_envelopes: vec![recovered_env],
            }),
        ))),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
        });
    };
    if rec_resp.restored_entitlement_headers.len() != 1 {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
        });
    }
    checked_inc_u32(&mut cases);

    let _ = invoke_ok(
        &subject,
        check,
        read_plan,
        contract_key(
            params.seed,
            702,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_blob_header: None,
                query: CustodyReadQuery::EntitlementEnvelopeRecord {
                    entitlement_id: sample_env.entitlement_id,
                    expected_interval: Some(sample_env.interval_index),
                },
            }),
        ))),
    )
    .await?;
    checked_inc_u32(&mut cases);

    let Some(seed_b_live) = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        0x72,
    ) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
        });
    };
    let Some(seed_b_twin) = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        0x72,
    ) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
        });
    };
    let _ = invoke_expect_refusal(
        &subject,
        recover_plan,
        contract_key(
            params.seed,
            703,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::RecoverRootFromHolderSeed(
            Box::new(RecoverRootFromHolderSeedRequest {
                recovery_mode: CustodyRecoveryMode::PreserveBindings,
                holder_seed: seed_b_live,
                publisher_derivation_seed: None,
                expected_principal: principal_b,
                signing_scheme: SignatureSchemeId::MlDsa87,
                expected_handshake_commitment: handshake,
                expected_pq_anchor_commitment: pq_anchor,
                target_envelope_algebras: BTreeSet::from([RecipientEnvelopeAlgebra::ModuleLweCat5]),
                chain_recovered_envelopes: Vec::new(),
            }),
        ))),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(CustodyRefusalDetailKind::RootRecoveryBindingMismatch),
            expected_unconsumed: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                        holder_seed: Some(seed_b_twin),
                        signing_secret: None,
                        pq_anchor_secret: None,
                        publisher_seed: None,
                    },
                },
            ),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    Ok(cases)
}
