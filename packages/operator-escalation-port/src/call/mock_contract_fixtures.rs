//! Deterministic `proptest` sample generators, distinct `StageIdempotencyKey` allocation, and at-bound / out-of-bounds alert fixture builders for [`super::mock_contract_runners`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PaymentAssetIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_compatibility_suite_id,
    build_deployment_id, build_entitlement_id, build_interval_index, build_parameter_set_digest,
    build_payment_asset_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
    IntentActionKind, IntentNonce, IntentNonceConstructorParams, VoucherNonce,
    VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, ReplayKeyingModeIdentifier,
    build_handshake_key_commitment,
};
use protocol_products::merkle_commitment::{
    MerkleObjectRole, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    CORRELATION_ID_BYTE_LENGTH, CompensationStepSummaryOverrides, ContentCommitmentAnchor,
    CustodiedMaterialSummary, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalatedDurableJobState, EscalationCompatibilityStatus, EscalationDiagnosticContext,
    EscalationDiagnosticContextOverrides, EscalationProtocolProfile, EscalationReplayWitness,
    HostCompensationAlertView, HostUnresolvableLeaseAlertView,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationAlertView, OperatorEscalationDeclarationError,
    OperatorEscalationEncodingVersion, OperatorEscalationIncidentKind, OperatorRecoveryAction,
    ProtocolCompensationAlertView, ProtocolEscalationAnchor, ProtocolUnresolvableLeaseAlertView,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, arb_malformed_operator_escalation_alert_product_for_form,
    arb_operator_escalation_alert_product_for_form, build_compensation_step_summary,
    build_escalation_diagnostic_context, build_raw_operator_escalation_alert_product,
};

use super::interface::{
    InternalAlertProductBuildReturn, InternalCompensationStepsBuildReturn,
    InternalKeyedSamplesReturn, InternalMalformedSamplesReturn, InternalProtocolAnchorBuildReturn,
    InternalStageKeyAllocReturn, KeyedAlertSample, OperatorEscalationContractError,
};

const CONTRACT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;
const CONTRACT_ESCALATED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;
const MAX_DISTINCT_SAMPLE_DRAW_ATTEMPTS: u32 = 4_096;

#[derive(Clone, Copy)]
pub(super) struct ValidAlertFixtureSpec {
    pub(super) attempt_count: u32,
    pub(super) custodied_secret_form: Option<SecretFormDescriptor>,
    pub(super) custodied_single_use_form: Option<SingleUseFormDescriptor>,
    pub(super) include_content_commitment: bool,
    pub(super) compensation_step_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum RawSingleUseSpec {
    Absent,
    PublicLength(u64),
    SecretBacked(SecretMaterialKind, u64),
}

#[derive(Clone, Copy)]
pub(super) struct RawAlertMutationSpec {
    pub(super) attempt_count: u32,
    pub(super) secret_spec: Option<(SecretMaterialKind, u64)>,
    pub(super) single_use_spec: RawSingleUseSpec,
    pub(super) compensation_steps: u32,
}

fn derive_chacha_seed(
    deterministic_seed: u64,
    alert_form: OperatorEscalationAlertFormDescriptor,
    salt: u8,
) -> [u8; 32] {
    let base = deterministic_seed.to_le_bytes();
    let form_code = alert_form.wire_code();
    let mut seed = [0_u8; 32];
    for (idx, slot) in seed.iter_mut().enumerate() {
        let base_byte = base.get(idx & 7).copied().unwrap_or(0xA5_u8);
        let idx_byte = u8::try_from(idx).unwrap_or(0x5A_u8);
        *slot = base_byte ^ form_code.wrapping_mul(17_u8) ^ salt.wrapping_add(idx_byte);
    }
    seed
}

pub(super) fn allocate_distinct_stage_key(
    incident_kind: OperatorEscalationIncidentKind,
    counter: &mut u64,
    used_keys: &mut BTreeSet<StageIdempotencyKey>,
) -> InternalStageKeyAllocReturn {
    let scope_kind = match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => IdempotencyScopeKind::StageExecution,
        OperatorEscalationIncidentKind::CompensationFailure => {
            IdempotencyScopeKind::SagaCompensation
        }
    };
    loop {
        *counter = counter.saturating_add(1_u64);
        let seq_bytes = counter.to_le_bytes();
        let mut correlation_id = [0x91_u8; CORRELATION_ID_BYTE_LENGTH];
        for (dest, src) in correlation_id.iter_mut().zip(seq_bytes.iter()) {
            *dest = *src;
        }
        let mut stage_identity_digest = [0xB3_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        for (dest, src) in stage_identity_digest.iter_mut().zip(seq_bytes.iter()) {
            *dest = *src;
        }
        let candidate = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis: CONTRACT_ISSUED_AT_UNIX_MILLIS,
        })
        .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)
        .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
        if used_keys.insert(candidate) {
            return Ok(candidate);
        }
    }
}

pub(super) fn generate_distinct_valid_samples(
    alert_form: OperatorEscalationAlertFormDescriptor,
    sample_count: u32,
    deterministic_seed: u64,
    salt: u8,
    used_keys: &mut BTreeSet<StageIdempotencyKey>,
) -> InternalKeyedSamplesReturn {
    let strategy = arb_operator_escalation_alert_product_for_form(alert_form);
    let seed = derive_chacha_seed(deterministic_seed, alert_form, salt);
    let config = Config {
        cases: sample_count,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let target_len = usize::try_from(sample_count).unwrap_or(0);
    let mut samples = Vec::with_capacity(target_len);
    let mut attempts: u32 = 0;
    while samples.len() < target_len {
        if attempts >= MAX_DISTINCT_SAMPLE_DRAW_ATTEMPTS {
            return Err(Box::new(
                OperatorEscalationContractError::GeneratorExhausted { alert_form },
            ));
        }
        attempts = attempts.saturating_add(1_u32);
        let tree = strategy.new_tree(&mut runner).map_err(|_| {
            Box::new(OperatorEscalationContractError::GeneratorExhausted { alert_form })
        })?;
        let alert_product = tree.current();
        let decoded = alert_product
            .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                accepted_form: alert_form,
            })
            .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
        let idempotency_key = decoded.diagnostic().idempotency_key;
        if used_keys.insert(idempotency_key) {
            samples.push(KeyedAlertSample {
                idempotency_key,
                alert_product,
            });
        }
    }
    Ok(samples)
}

pub(super) fn generate_malformed_samples(
    alert_form: OperatorEscalationAlertFormDescriptor,
    sample_count: u32,
    deterministic_seed: u64,
) -> InternalMalformedSamplesReturn {
    let strategy = arb_malformed_operator_escalation_alert_product_for_form(alert_form);
    let seed = derive_chacha_seed(deterministic_seed, alert_form, 0xD7_u8);
    let config = Config {
        cases: sample_count,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let target_len = usize::try_from(sample_count).unwrap_or(0);
    let mut samples = Vec::with_capacity(target_len);
    for _ in 0..sample_count {
        let tree = strategy.new_tree(&mut runner).map_err(|_| {
            Box::new(OperatorEscalationContractError::GeneratorExhausted { alert_form })
        })?;
        samples.push(tree.current());
    }
    Ok(samples)
}

fn build_rich_protocol_anchor(
    profile: EscalationProtocolProfile,
) -> InternalProtocolAnchorBuildReturn {
    let (namespace, chain_id, principal_form, entitlement_form, credential_form, witness) =
        match profile {
            EscalationProtocolProfile::HostOnly | EscalationProtocolProfile::BaseEvm => {
                let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    counter: 0_u64,
                })
                .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)
                .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
                (
                    Caip2ChainNamespace::Eip155,
                    8_453_u64,
                    PrincipalIdFormDescriptor::EvmBytes20,
                    EntitlementIdFormDescriptor::EvmUint256,
                    CredentialForm::BonehBoyenBls12_381Entitlement,
                    EscalationReplayWitness::AccountIntent {
                        action_kind: IntentActionKind::Deliver,
                        intent_nonce: nonce,
                    },
                )
            }
            EscalationProtocolProfile::ChainPq => {
                let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                    nonce: 1_u64,
                })
                .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)
                .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
                (
                    Caip2ChainNamespace::ChainPq,
                    512_001_u64,
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                    EntitlementIdFormDescriptor::ProtocolBytes64,
                    CredentialForm::C12MpCat5Asset,
                    EscalationReplayWitness::EscrowClaimVoucher {
                        proof_class: ClaimProofClassIdentifier::Provenance,
                        voucher_nonce,
                    },
                )
            }
        };
    let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace,
        chain_id,
    })
    .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)
    .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
    Ok(ProtocolEscalationAnchor {
        caip2_chain_id,
        deployment_id: Some(build_deployment_id(
            DeploymentIdConstructorParamsOverrides::default(),
        )),
        compatibility_suite_id: Some(build_compatibility_suite_id(
            CompatibilitySuiteIdConstructorParamsOverrides::default(),
        )),
        parameter_set_digest: Some(build_parameter_set_digest(
            ParameterSetDigestConstructorParamsOverrides::default(),
        )),
        principal_id: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(principal_form),
            view: None,
        })),
        entitlement_id: Some(build_entitlement_id(
            EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(entitlement_form),
                view: None,
            },
        )),
        interval_index: Some(build_interval_index(
            IntervalIndexConstructorParamsOverrides::default(),
        )),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        payment_asset_id: Some(build_payment_asset_id(
            PaymentAssetIdConstructorParamsOverrides::default(),
        )),
        handshake_key_commitment: Some(build_handshake_key_commitment(
            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
        )),
        credential_form: Some(credential_form),
        replay_witness: Some(witness),
    })
}

pub(super) fn build_valid_alert_for_form(
    alert_form: OperatorEscalationAlertFormDescriptor,
    idempotency_key: StageIdempotencyKey,
    spec: ValidAlertFixtureSpec,
) -> InternalAlertProductBuildReturn {
    let durable_job_state = match alert_form.incident_kind() {
        OperatorEscalationIncidentKind::UnresolvableLease => {
            EscalatedDurableJobState::LapsedInFlightUnresolvable
        }
        OperatorEscalationIncidentKind::CompensationFailure => {
            EscalatedDurableJobState::CompensationHalted
        }
    };
    let content_commitment = if spec.include_content_commitment {
        Some(ContentCommitmentAnchor {
            object_role: MerkleObjectRole::Plaintext,
            merkle_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
        })
    } else {
        None
    };
    let diagnostic: EscalationDiagnosticContext =
        build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
            idempotency_key: Some(idempotency_key),
            escalated_at_unix_millis: Some(CONTRACT_ESCALATED_AT_UNIX_MILLIS),
            attempt_count: Some(spec.attempt_count),
            durable_job_state: Some(durable_job_state),
            custodied_material: Some(CustodiedMaterialSummary {
                custodied_secret_form: spec.custodied_secret_form,
                custodied_single_use_form: spec.custodied_single_use_form,
                content_commitment,
            }),
            ..EscalationDiagnosticContextOverrides::default()
        });
    let build_steps = || -> InternalCompensationStepsBuildReturn {
        let mut steps = Vec::with_capacity(spec.compensation_step_count);
        for step_idx in 0..spec.compensation_step_count {
            let tag_byte = u8::try_from(step_idx.saturating_add(1)).unwrap_or(1_u8);
            let step_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                scope_kind: IdempotencyScopeKind::SagaCompensation,
                correlation_id: *idempotency_key.correlation_id(),
                stage_identity_digest: [tag_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                issued_at_unix_millis: idempotency_key.issued_at_unix_millis(),
            })
            .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)
            .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))?;
            steps.push(build_compensation_step_summary(
                CompensationStepSummaryOverrides {
                    step_key: Some(step_key),
                    ..CompensationStepSummaryOverrides::default()
                },
            ));
        }
        Ok(steps)
    };
    let view = match alert_form {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            OperatorEscalationAlertView::HostProcessUnresolvableLease(
                HostUnresolvableLeaseAlertView { diagnostic },
            )
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                ProtocolUnresolvableLeaseAlertView {
                    diagnostic,
                    protocol_anchor: build_rich_protocol_anchor(
                        EscalationProtocolProfile::BaseEvm,
                    )?,
                },
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
            OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                ProtocolUnresolvableLeaseAlertView {
                    diagnostic,
                    protocol_anchor: build_rich_protocol_anchor(
                        EscalationProtocolProfile::ChainPq,
                    )?,
                },
            )
        }
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
            OperatorEscalationAlertView::HostProcessCompensationAlert(HostCompensationAlertView {
                diagnostic,
                compensation_steps: build_steps()?,
            })
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                ProtocolCompensationAlertView {
                    diagnostic,
                    protocol_anchor: build_rich_protocol_anchor(
                        EscalationProtocolProfile::BaseEvm,
                    )?,
                    compensation_steps: build_steps()?,
                },
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
            OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                ProtocolCompensationAlertView {
                    diagnostic,
                    protocol_anchor: build_rich_protocol_anchor(
                        EscalationProtocolProfile::ChainPq,
                    )?,
                    compensation_steps: build_steps()?,
                },
            )
        }
    };
    OperatorEscalationAlertProduct::try_new(OperatorEscalationAlertProductConstructorParams {
        form_descriptor: alert_form,
        view,
    })
    .map_err(|err| Box::new(OperatorEscalationContractError::Declaration(err)))
}

pub(super) fn build_raw_boundary_alert(
    alert_form: OperatorEscalationAlertFormDescriptor,
    idempotency_key: StageIdempotencyKey,
    mutation: RawAlertMutationSpec,
) -> OperatorEscalationAlertProduct {
    let mut bytes = Vec::with_capacity(512);
    bytes.push(OperatorEscalationEncodingVersion::V1.wire_code());
    bytes.push(alert_form.wire_code());
    bytes.push(idempotency_key.scope_kind().tag());
    bytes.extend_from_slice(idempotency_key.correlation_id());
    bytes.extend_from_slice(idempotency_key.stage_identity_digest());
    bytes.extend_from_slice(&idempotency_key.issued_at_unix_millis().to_le_bytes());
    bytes.extend_from_slice(&1_u64.to_le_bytes());
    bytes.extend_from_slice(&[0x33_u8; 64]);
    bytes.extend_from_slice(&CONTRACT_ESCALATED_AT_UNIX_MILLIS.to_le_bytes());
    bytes.extend_from_slice(&mutation.attempt_count.to_le_bytes());
    bytes.push(0_u8);
    bytes.push(EscalatedCapabilityKind::FilesystemCommit.wire_code());
    bytes.push(DegradedDependencyKind::LocalFilesystem.wire_code());
    bytes.push(EscalationCompatibilityStatus::SuiteAdmitted.wire_code());
    let durable_state = match alert_form.incident_kind() {
        OperatorEscalationIncidentKind::UnresolvableLease => {
            EscalatedDurableJobState::LapsedInFlightUnresolvable
        }
        OperatorEscalationIncidentKind::CompensationFailure => {
            EscalatedDurableJobState::CompensationHalted
        }
    };
    bytes.push(durable_state.wire_code());
    bytes.push(OperatorRecoveryAction::RunGuidedRepair.wire_code());
    match mutation.secret_spec {
        None => bytes.push(0_u8),
        Some((material_kind, declared_len)) => {
            bytes.push(1_u8);
            bytes.push(material_kind.tag());
            bytes.extend_from_slice(&declared_len.to_le_bytes());
        }
    }
    match mutation.single_use_spec {
        RawSingleUseSpec::Absent => bytes.push(0_u8),
        RawSingleUseSpec::PublicLength(declared_len) => {
            bytes.push(1_u8);
            bytes.push(4_u8);
            bytes.push(PublicSingleUseMaterialKind::SignedIntent.tag());
            bytes.extend_from_slice(&declared_len.to_le_bytes());
        }
        RawSingleUseSpec::SecretBacked(material_kind, declared_len) => {
            bytes.push(1_u8);
            bytes.push(1_u8);
            bytes.push(material_kind.tag());
            bytes.extend_from_slice(&declared_len.to_le_bytes());
        }
    }
    bytes.push(0_u8);
    match alert_form.protocol_profile() {
        EscalationProtocolProfile::HostOnly => {}
        EscalationProtocolProfile::BaseEvm => {
            let caip2 = b"eip155:8453";
            bytes.extend_from_slice(&11_u32.to_le_bytes());
            bytes.extend_from_slice(caip2);
            bytes.extend_from_slice(&[0_u8; 11]);
        }
        EscalationProtocolProfile::ChainPq => {
            let caip2 = b"chainpq:512001";
            bytes.extend_from_slice(&14_u32.to_le_bytes());
            bytes.extend_from_slice(caip2);
            bytes.extend_from_slice(&[0_u8; 11]);
        }
    }
    match alert_form.incident_kind() {
        OperatorEscalationIncidentKind::UnresolvableLease => {}
        OperatorEscalationIncidentKind::CompensationFailure => {
            bytes.extend_from_slice(&mutation.compensation_steps.to_le_bytes());
            for idx in 0..mutation.compensation_steps {
                let step_byte = u8::try_from(idx.saturating_add(1)).unwrap_or(1_u8);
                bytes.push(IdempotencyScopeKind::SagaCompensation.tag());
                bytes.extend_from_slice(idempotency_key.correlation_id());
                bytes.extend_from_slice(&[step_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]);
                bytes.extend_from_slice(&idempotency_key.issued_at_unix_millis().to_le_bytes());
                bytes.extend_from_slice(&1_u64.to_le_bytes());
                bytes.push(EscalatedCapabilityKind::PackageManagerRedirect.wire_code());
                bytes.push(0_u8);
            }
        }
    }
    build_raw_operator_escalation_alert_product(alert_form, bytes)
}
