//! Deterministic seeded `proptest` valid- and malformed-sample materialization for [`super`].

use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentProductOverrides, SignedIntentReceiptParams, SignedIntentView,
    arb_malformed_signed_intent_product, arb_signed_intent_product_for_form,
    build_signed_intent_product_from_custody,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor,
    arb_malformed_tls_profile_descriptor, arb_tls_profile_descriptor_for_form,
};

use crate::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MIN_QUOTA_ALLOWANCE_UNITS, MIN_SPONSOR_UNITS, QuotaAllowance,
    QuotaAllowanceConstructorParams, QuotaAllowanceFormDescriptor, QuotaAllowanceReceiptParams,
    QuotaAllowanceView, SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams,
    SponsorshipEnvelopeFormDescriptor, SponsorshipEnvelopeReceiptParams,
    SubmissionDeclarationError, SubmissionDeduplicationKey, SubmissionPlanParameters,
    arb_malformed_quota_allowance, arb_malformed_sponsorship_envelope,
    arb_quota_allowance_for_form, arb_sponsorship_envelope_for_form,
};

use super::interface_contract::{SubmissionContractCheckKind, SubmissionContractError};

const MAX_MATCHING_MALFORMED_ATTEMPTS: usize = 64;
const MIN_CONTRACT_UNEXPIRED_UNIX_SECONDS: u64 = 4_102_444_800_u64;
const MAX_CONTRACT_UNEXPIRED_UNIX_SECONDS: u64 = 253_402_300_799_u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ContractRunnerDomain {
    Producer,
    Consumer,
}

impl ContractRunnerDomain {
    pub(super) const fn domain_byte(self) -> u8 {
        match self {
            Self::Producer => 0x50_u8,
            Self::Consumer => 0x43_u8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InvocationIdentity {
    pub(super) domain: ContractRunnerDomain,
    pub(super) invocation_seq: u64,
}

impl InvocationIdentity {
    pub(super) const fn domain_byte(self) -> u8 {
        self.domain.domain_byte()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct InvocationSequence {
    domain: ContractRunnerDomain,
    last_seq: u64,
}

impl InvocationSequence {
    pub(super) const fn new(domain: ContractRunnerDomain) -> Self {
        Self {
            domain,
            last_seq: 0,
        }
    }

    pub(super) fn next_invocation(
        &mut self,
        check: SubmissionContractCheckKind,
    ) -> Result<InvocationIdentity, SubmissionContractError> {
        let invocation_seq = self
            .last_seq
            .checked_add(1)
            .ok_or(SubmissionContractError::OutputPropertyMismatch { check })?;
        self.last_seq = invocation_seq;
        Ok(InvocationIdentity {
            domain: self.domain,
            invocation_seq,
        })
    }
}

const fn clamp_unexpired_unix_seconds(raw_unix_seconds: u64) -> u64 {
    if raw_unix_seconds < MIN_CONTRACT_UNEXPIRED_UNIX_SECONDS {
        MIN_CONTRACT_UNEXPIRED_UNIX_SECONDS
    } else if raw_unix_seconds > MAX_CONTRACT_UNEXPIRED_UNIX_SECONDS {
        MAX_CONTRACT_UNEXPIRED_UNIX_SECONDS
    } else {
        raw_unix_seconds
    }
}

fn derive_evm_acting_identity(
    identity: InvocationIdentity,
    sample_seed: u64,
    target_contract: &[u8; EVM_PRINCIPAL_ID_BYTES],
) -> [u8; EVM_PRINCIPAL_ID_BYTES] {
    let mut bytes = [0_u8; EVM_PRINCIPAL_ID_BYTES];
    bytes[0] = identity.domain_byte();
    bytes[1..9].copy_from_slice(&identity.invocation_seq.to_be_bytes());
    bytes[9..17].copy_from_slice(&sample_seed.to_be_bytes());
    bytes[17] = 0xA1_u8;
    bytes[18] = 0xC3_u8;
    bytes[19] = 0x3C_u8;
    if &bytes == target_contract {
        bytes[17] ^= 0xFF_u8;
    }
    bytes
}

fn derive_pq_acting_identity(
    identity: InvocationIdentity,
    sample_seed: u64,
    target_contract: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
    bytes[0] = identity.domain_byte();
    bytes[1..9].copy_from_slice(&identity.invocation_seq.to_be_bytes());
    bytes[9..17].copy_from_slice(&sample_seed.to_be_bytes());
    bytes[17] = 0xA1_u8;
    bytes[18] = 0xC3_u8;
    bytes[19] = 0x3C_u8;
    let tail = seed_bytes(sample_seed, identity.invocation_seq);
    bytes[20..52].copy_from_slice(&tail);
    bytes[52..64].fill(identity.domain_byte());
    if &bytes == target_contract {
        bytes[17] ^= 0xFF_u8;
    }
    bytes
}

pub(super) fn seed_bytes(base_seed: u64, salt: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mixed_a = base_seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(salt);
    let mixed_b = mixed_a.rotate_left(17) ^ salt.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mixed_c = mixed_b.rotate_left(29).wrapping_add(base_seed);
    let mixed_d = mixed_c.rotate_left(13) ^ mixed_a;
    out[0..8].copy_from_slice(&mixed_a.to_le_bytes());
    out[8..16].copy_from_slice(&mixed_b.to_le_bytes());
    out[16..24].copy_from_slice(&mixed_c.to_le_bytes());
    out[24..32].copy_from_slice(&mixed_d.to_le_bytes());
    out
}

fn new_runner(seed: [u8; 32]) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    )
}

pub(super) fn sample_one<S: Strategy>(
    strategy: &S,
    seed: [u8; 32],
    check: SubmissionContractCheckKind,
) -> Result<S::Value, SubmissionContractError> {
    let mut runner = new_runner(seed);
    strategy
        .new_tree(&mut runner)
        .map(|tree| tree.current())
        .map_err(|_| SubmissionContractError::OutputPropertyMismatch { check })
}

fn align_intent_view(
    mut view: SignedIntentView,
    plan_params: &SubmissionPlanParameters,
    intent_action: IntentActionKind,
    identity: InvocationIdentity,
    sample_seed: u64,
) -> Result<SignedIntentView, SubmissionContractError> {
    let target_chain_num = plan_params.target_chain_id().chain_id();
    let max_bytes = plan_params.max_call_payload_bytes();
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: identity.invocation_seq,
    })
    .map_err(|err| {
        SubmissionContractError::Declaration(SubmissionDeclarationError::IntentAndVoucherForms(err))
    })?;
    match &mut view {
        SignedIntentView::EvmEip712(evm) => {
            evm.chain_id = target_chain_num;
            evm.acting_identity =
                derive_evm_acting_identity(identity, sample_seed, &evm.target_contract);
            evm.action_kind = intent_action;
            evm.intent_nonce = intent_nonce;
            evm.expires_at_unix_seconds = clamp_unexpired_unix_seconds(evm.expires_at_unix_seconds);
            if evm.call_payload.len() > max_bytes {
                evm.call_payload.truncate(max_bytes);
            }
            if evm.call_payload.len() < MIN_INTENT_CALL_PAYLOAD_BYTES {
                evm.call_payload.push(0xAA);
            }
        }
        SignedIntentView::PqNativeMlDsa87(pq) => {
            pq.chain_id = target_chain_num;
            pq.acting_identity =
                derive_pq_acting_identity(identity, sample_seed, &pq.target_contract);
            pq.action_kind = intent_action;
            pq.intent_nonce = intent_nonce;
            pq.expires_at_unix_seconds = clamp_unexpired_unix_seconds(pq.expires_at_unix_seconds);
            if pq.call_payload.len() > max_bytes {
                pq.call_payload.truncate(max_bytes);
            }
            if pq.call_payload.len() < MIN_INTENT_CALL_PAYLOAD_BYTES {
                pq.call_payload.push(0xAA);
            }
        }
    }
    Ok(view)
}

pub(super) struct AlignedIntentBundle {
    pub(super) product: SignedIntentProduct,
    pub(super) mirror_product: SignedIntentProduct,
    pub(super) deduplication_key: SubmissionDeduplicationKey,
}

pub(super) fn materialize_aligned_intent(
    plan_params: &SubmissionPlanParameters,
    intent_action: IntentActionKind,
    identity: InvocationIdentity,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<AlignedIntentBundle, SubmissionContractError> {
    let form = plan_params.signed_intent_form();
    let strat = arb_signed_intent_product_for_form(form);
    let raw_product = sample_one(&strat, seed_bytes(sample_seed, 1), check)?;
    let decoded = raw_product
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: form,
        })
        .map_err(|err| {
            SubmissionContractError::Declaration(SubmissionDeclarationError::IntentAndVoucherForms(
                err,
            ))
        })?;
    let aligned_view =
        align_intent_view(decoded, plan_params, intent_action, identity, sample_seed)?;
    let deduplication_key = SubmissionDeduplicationKey::from_signed_intent_view(&aligned_view)
        .map_err(SubmissionContractError::Declaration)?;
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: form,
        view: aligned_view.clone(),
    })
    .map_err(|err| {
        SubmissionContractError::Declaration(SubmissionDeclarationError::IntentAndVoucherForms(err))
    })?;
    let mirror_product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: form,
        view: aligned_view,
    })
    .map_err(|err| {
        SubmissionContractError::Declaration(SubmissionDeclarationError::IntentAndVoucherForms(err))
    })?;
    Ok(AlignedIntentBundle {
        product,
        mirror_product,
        deduplication_key,
    })
}

fn distinct_principal_from(other: &PrincipalId, namespace: Caip2ChainNamespace) -> PrincipalId {
    let candidate = match namespace {
        Caip2ChainNamespace::Eip155 => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0xA5_u8; EVM_PRINCIPAL_ID_BYTES],
            })),
        }),
        Caip2ChainNamespace::ChainPq => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [0xA5_u8; BYTES64_IDENTIFIER_BYTES],
                },
            )),
        }),
    };
    if &candidate != other {
        return candidate;
    }
    match namespace {
        Caip2ChainNamespace::Eip155 => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x5A_u8; EVM_PRINCIPAL_ID_BYTES],
            })),
        }),
        Caip2ChainNamespace::ChainPq => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [0x5A_u8; BYTES64_IDENTIFIER_BYTES],
                },
            )),
        }),
    }
}

pub(super) fn materialize_aligned_sponsorship(
    form: SponsorshipEnvelopeFormDescriptor,
    plan_params: &SubmissionPlanParameters,
    dedup_key: &SubmissionDeduplicationKey,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<SponsorshipEnvelope, SubmissionContractError> {
    let strat = arb_sponsorship_envelope_for_form(form);
    let sampled = sample_one(&strat, seed_bytes(sample_seed, 3), check)?;
    let mut view = sampled
        .decode_receipt(SponsorshipEnvelopeReceiptParams {
            accepted_form: form,
        })
        .map_err(SubmissionContractError::Declaration)?;
    view.chain_id = plan_params.target_chain_id().clone();
    view.beneficiary_principal = dedup_key.acting_identity().clone();
    if view.sponsor_principal == view.beneficiary_principal {
        view.sponsor_principal =
            distinct_principal_from(&view.beneficiary_principal, view.chain_id.namespace());
    }
    view.intent_nonce = dedup_key.intent_nonce();
    view.unsigned_intent_digest = *dedup_key.unsigned_intent_commitment();
    view.max_sponsor_units = plan_params.max_sponsor_units().max(MIN_SPONSOR_UNITS);
    view.valid_until_unix_seconds = clamp_unexpired_unix_seconds(view.valid_until_unix_seconds);
    SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(SubmissionContractError::Declaration)
}

pub(super) fn materialize_aligned_quota(
    form: QuotaAllowanceFormDescriptor,
    plan_params: &SubmissionPlanParameters,
    dedup_key: &SubmissionDeduplicationKey,
    intent_action: IntentActionKind,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<QuotaAllowance, SubmissionContractError> {
    let strat = arb_quota_allowance_for_form(form);
    let sampled = sample_one(&strat, seed_bytes(sample_seed, 4), check)?;
    let mut view = sampled
        .decode_receipt(QuotaAllowanceReceiptParams {
            accepted_form: form,
        })
        .map_err(SubmissionContractError::Declaration)?;
    let target_chain = plan_params.target_chain_id().clone();
    let ns = target_chain.namespace();
    let grantee = dedup_key.acting_identity().clone();
    let granter = distinct_principal_from(&grantee, ns);
    let required_units = plan_params
        .max_sponsor_units()
        .clamp(MIN_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_ALLOWANCE_UNITS);
    match &mut view {
        QuotaAllowanceView::PeriodicWindow(v) => {
            v.chain_id = target_chain;
            v.granter_principal = granter;
            v.grantee_principal = grantee;
            v.total_spend_limit_units = v
                .total_spend_limit_units
                .clamp(required_units, MAX_QUOTA_ALLOWANCE_UNITS);
            v.remaining_units = v
                .remaining_units
                .clamp(required_units, v.total_spend_limit_units);
            v.periodic_window.period_spend_limit_units = v
                .periodic_window
                .period_spend_limit_units
                .clamp(required_units, v.total_spend_limit_units);
            v.periodic_window.period_remaining_units = v
                .periodic_window
                .period_remaining_units
                .clamp(required_units, v.periodic_window.period_spend_limit_units);
            v.periodic_window.period_reset_at_unix_seconds =
                clamp_unexpired_unix_seconds(v.periodic_window.period_reset_at_unix_seconds);
            v.expires_at_unix_seconds = clamp_unexpired_unix_seconds(v.expires_at_unix_seconds)
                .max(v.periodic_window.period_reset_at_unix_seconds);
        }
        QuotaAllowanceView::AllowedActions(v) => {
            v.chain_id = target_chain;
            v.granter_principal = granter;
            v.grantee_principal = grantee;
            v.total_spend_limit_units = v
                .total_spend_limit_units
                .clamp(required_units, MAX_QUOTA_ALLOWANCE_UNITS);
            v.remaining_units = v
                .remaining_units
                .clamp(required_units, v.total_spend_limit_units);
            v.expires_at_unix_seconds = clamp_unexpired_unix_seconds(v.expires_at_unix_seconds);
            v.allowed_actions.insert(intent_action);
        }
        QuotaAllowanceView::PeriodicAllowedActions(v) => {
            v.chain_id = target_chain;
            v.granter_principal = granter;
            v.grantee_principal = grantee;
            v.total_spend_limit_units = v
                .total_spend_limit_units
                .clamp(required_units, MAX_QUOTA_ALLOWANCE_UNITS);
            v.remaining_units = v
                .remaining_units
                .clamp(required_units, v.total_spend_limit_units);
            v.periodic_window.period_spend_limit_units = v
                .periodic_window
                .period_spend_limit_units
                .clamp(required_units, v.total_spend_limit_units);
            v.periodic_window.period_remaining_units = v
                .periodic_window
                .period_remaining_units
                .clamp(required_units, v.periodic_window.period_spend_limit_units);
            v.periodic_window.period_reset_at_unix_seconds =
                clamp_unexpired_unix_seconds(v.periodic_window.period_reset_at_unix_seconds);
            v.expires_at_unix_seconds = clamp_unexpired_unix_seconds(v.expires_at_unix_seconds)
                .max(v.periodic_window.period_reset_at_unix_seconds);
            v.allowed_actions.insert(intent_action);
        }
    }
    QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(SubmissionContractError::Declaration)
}

pub(super) fn materialize_valid_tls(
    form: TlsProfileDescriptorFormDescriptor,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<TlsProfileDescriptor, SubmissionContractError> {
    let strat = arb_tls_profile_descriptor_for_form(form);
    sample_one(&strat, seed_bytes(sample_seed, 2), check)
}

pub(super) fn materialize_malformed_signed_intent_pair(
    form: SignedIntentFormDescriptor,
    raw_bytes_override: Option<&[u8]>,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<(SignedIntentProduct, SignedIntentProduct), SubmissionContractError> {
    if let Some(raw_bytes) = raw_bytes_override {
        let mut normalized = if raw_bytes.is_empty() {
            vec![0_u8]
        } else {
            raw_bytes.to_vec()
        };
        if normalized.len() > MAX_SINGLE_USE_BYTE_LENGTH {
            normalized.truncate(MAX_SINGLE_USE_BYTE_LENGTH);
        }
        let make_one = || -> Result<SignedIntentProduct, SubmissionContractError> {
            let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: normalized.len(),
                },
                material: SingleUseMaterial::Public(normalized.clone()),
            })
            .map_err(|_| SubmissionContractError::OutputPropertyMismatch { check })?;
            Ok(build_signed_intent_product_from_custody(
                SignedIntentProductOverrides {
                    form_descriptor: Some(form),
                    custody: Some(custody),
                },
            ))
        };
        return Ok((make_one()?, make_one()?));
    }
    let strat = arb_malformed_signed_intent_product(form);
    let seed = seed_bytes(sample_seed, 11);
    let submitted = sample_one(&strat, seed, check)?;
    let expected = sample_one(&strat, seed, check)?;
    Ok((submitted, expected))
}

pub(super) fn materialize_malformed_tls(
    form: TlsProfileDescriptorFormDescriptor,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<TlsProfileDescriptor, SubmissionContractError> {
    let strat = arb_malformed_tls_profile_descriptor(form);
    sample_one(&strat, seed_bytes(sample_seed, 12), check)
}

pub(super) fn materialize_malformed_sponsorship(
    expected_form: SponsorshipEnvelopeFormDescriptor,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<SponsorshipEnvelope, SubmissionContractError> {
    let strat = arb_malformed_sponsorship_envelope();
    for attempt in 0..MAX_MATCHING_MALFORMED_ATTEMPTS {
        let salt = 13_u64.wrapping_add(u64::try_from(attempt).unwrap_or(0));
        let candidate = sample_one(&strat, seed_bytes(sample_seed, salt), check)?;
        if candidate.form_descriptor() == expected_form {
            return Ok(candidate);
        }
    }
    Err(SubmissionContractError::OutputPropertyMismatch { check })
}

pub(super) fn materialize_malformed_quota(
    expected_form: QuotaAllowanceFormDescriptor,
    sample_seed: u64,
    check: SubmissionContractCheckKind,
) -> Result<QuotaAllowance, SubmissionContractError> {
    let strat = arb_malformed_quota_allowance();
    for attempt in 0..MAX_MATCHING_MALFORMED_ATTEMPTS {
        let salt = 14_u64.wrapping_add(u64::try_from(attempt).unwrap_or(0));
        let candidate = sample_one(&strat, seed_bytes(sample_seed, salt), check)?;
        if candidate.form_descriptor() == expected_form {
            return Ok(candidate);
        }
    }
    Err(SubmissionContractError::OutputPropertyMismatch { check })
}
