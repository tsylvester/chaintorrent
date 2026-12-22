//! Deterministic TLS, signed-intent, sponsorship, quota, stage-key, and port-payload fixture builders for [`super::run_submission_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, MAX_SECP256K1_SIGNATURE_BYTES, PqSignedIntentView,
    SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, ML_DSA_87_SIGNATURE_BYTES, PinnedTlsProfileView,
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams, TlsProfileDescriptorView, WebPkiTlsProfileView,
    arb_malformed_tls_profile_descriptor,
};

use crate::declaration::{
    AllowedActionsQuotaView, PeriodicAllowedActionsQuotaView, PeriodicWindowQuotaView,
    QuotaAllowance, QuotaAllowanceConstructorParams, QuotaAllowanceFormDescriptor,
    QuotaAllowanceView, QuotaPeriodicWindow, SponsorshipEnvelope,
    SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeView, SubmissionDeclarationError, SubmissionDeduplicationKey,
    SubmissionOperationKind,
};
use crate::port::{
    SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionKeyedRequest,
    SubmissionPortPayload,
};

use super::contract_helpers::CONTRACT_DEFAULT_EXPIRY_SECS;
use super::interface::{SubmissionPortContractCheck, SubmissionPortContractViolation};

pub(super) fn build_tls_descriptor(
    form: TlsProfileDescriptorFormDescriptor,
    zero_rtt_early_data_enabled: bool,
    check: SubmissionPortContractCheck,
) -> Result<TlsProfileDescriptor, SubmissionPortContractViolation> {
    let view = match form {
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
                primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
                cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
                classical_only_ecdhe_enabled: false,
                kyber_draft_enabled: false,
                fips203_ek_validation_required: true,
                hedged_encapsulation_rng_required: true,
                zero_rtt_early_data_enabled,
                pinned_peer_scheme: SignatureSchemeId::MlDsa87,
                pinned_mldsa87_key_commitment: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
            })
        }
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
                primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
                cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
                classical_only_ecdhe_enabled: false,
                kyber_draft_enabled: false,
                fips203_ek_validation_required: true,
                hedged_encapsulation_rng_required: true,
                zero_rtt_early_data_enabled,
            })
        }
    };
    TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::KeyCommitment(err)),
    })
}

pub(super) fn build_malformed_tls_descriptor(
    form: TlsProfileDescriptorFormDescriptor,
    check: SubmissionPortContractCheck,
) -> Result<TlsProfileDescriptor, SubmissionPortContractViolation> {
    let strategy = arb_malformed_tls_profile_descriptor(form);
    let mut fallback: Option<TlsProfileDescriptor> = None;
    for attempt in 0_u8..64_u8 {
        let seed = [attempt.wrapping_add(0x31); 32];
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 1,
                failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        );
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            let candidate = tree.current();
            if let Err(err) = candidate.decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: form,
            }) {
                if err == KeyCommitmentError::ZeroRttEarlyDataEnabled {
                    return Ok(candidate);
                }
                if fallback.is_none() {
                    fallback = Some(candidate);
                }
            }
        }
    }
    fallback.ok_or(SubmissionPortContractViolation::StateInvariantMismatch {
        check,
        operation_kind: SubmissionOperationKind::SubmitIntent,
    })
}

pub(super) struct IntentFixture {
    pub(super) product: SignedIntentProduct,
    pub(super) expected_copy: SignedIntentProduct,
    pub(super) deduplication_key: SubmissionDeduplicationKey,
}

pub(super) fn build_intent_fixture(
    chain_id: &Caip2ChainId,
    action_kind: IntentActionKind,
    nonce_counter: u64,
    sig_fill: u8,
    digest_fill: u8,
    check: SubmissionPortContractCheck,
) -> Result<IntentFixture, SubmissionPortContractViolation> {
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: nonce_counter,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IntentAndVoucherForms(err)),
    })?;
    let (form_descriptor, view) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (
            SignedIntentFormDescriptor::EvmEip712,
            SignedIntentView::EvmEip712(EvmSignedIntentView {
                chain_id: chain_id.chain_id(),
                target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
                action_kind,
                intent_nonce,
                expires_at_unix_seconds: CONTRACT_DEFAULT_EXPIRY_SECS,
                eip712_domain_separator: [digest_fill; EIP712_HASH_BYTES],
                eip712_struct_hash: [digest_fill.wrapping_add(1); EIP712_HASH_BYTES],
                call_payload: vec![0xAA, digest_fill],
                signer_scheme: SignatureSchemeId::Secp256k1,
                signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                signature_bytes: vec![sig_fill; MAX_SECP256K1_SIGNATURE_BYTES],
            }),
        ),
        Caip2ChainNamespace::ChainPq => (
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                chain_id: chain_id.chain_id(),
                target_contract: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                acting_identity: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                action_kind,
                intent_nonce,
                expires_at_unix_seconds: CONTRACT_DEFAULT_EXPIRY_SECS,
                unsigned_intent_digest: [digest_fill; BYTES64_IDENTIFIER_BYTES],
                call_payload: vec![0xAA, digest_fill],
                signer_scheme: SignatureSchemeId::MlDsa87,
                signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                signature_bytes: vec![sig_fill; ML_DSA_87_SIGNATURE_BYTES],
            }),
        ),
    };
    let deduplication_key =
        SubmissionDeduplicationKey::from_signed_intent_view(&view).map_err(|source| {
            SubmissionPortContractViolation::DeclarationFailed {
                check,
                source: Box::new(source),
            }
        })?;
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor,
        view: view.clone(),
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IntentAndVoucherForms(err)),
    })?;
    let expected_copy = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IntentAndVoucherForms(err)),
    })?;
    Ok(IntentFixture {
        product,
        expected_copy,
        deduplication_key,
    })
}

fn build_sponsor_principal(
    namespace: Caip2ChainNamespace,
    fill: u8,
    check: SubmissionPortContractCheck,
) -> Result<PrincipalId, SubmissionPortContractViolation> {
    let (form_descriptor, view) = match namespace {
        Caip2ChainNamespace::Eip155 => (
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
            }),
        ),
        Caip2ChainNamespace::ChainPq => (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            }),
        ),
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::DeploymentIdentity(err)),
    })
}

pub(super) fn build_sponsorship_for_plan(
    form: SponsorshipEnvelopeFormDescriptor,
    dedup: &SubmissionDeduplicationKey,
    max_sponsor_units: u64,
    valid_until_unix_seconds: u64,
    check: SubmissionPortContractCheck,
) -> Result<SponsorshipEnvelope, SubmissionPortContractViolation> {
    let sponsor_principal = build_sponsor_principal(dedup.chain_id().namespace(), 0xA9, check)?;
    let (sponsor_scheme, sponsor_signature) = match form {
        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => (
            SignatureSchemeId::Secp256k1,
            vec![0x88_u8; MAX_SECP256K1_SIGNATURE_BYTES],
        ),
        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => (
            SignatureSchemeId::MlDsa87,
            vec![0x88_u8; ML_DSA_87_SIGNATURE_BYTES],
        ),
    };
    SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
        form_descriptor: form,
        view: SponsorshipEnvelopeView {
            chain_id: dedup.chain_id().clone(),
            sponsor_principal,
            beneficiary_principal: dedup.acting_identity().clone(),
            intent_nonce: dedup.intent_nonce(),
            unsigned_intent_digest: *dedup.unsigned_intent_commitment(),
            max_sponsor_units,
            valid_until_unix_seconds,
            sponsor_scheme,
            sponsor_key_commitment: [0x79_u8; BYTES64_IDENTIFIER_BYTES],
            sponsor_signature,
        },
    })
    .map_err(
        |source| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(source),
        },
    )
}

pub(super) fn build_quota_for_plan(
    form: QuotaAllowanceFormDescriptor,
    dedup: &SubmissionDeduplicationKey,
    total_spend_limit_units: u64,
    remaining_units: u64,
    expires_at_unix_seconds: u64,
    allowed_actions: BTreeSet<IntentActionKind>,
    check: SubmissionPortContractCheck,
) -> Result<QuotaAllowance, SubmissionPortContractViolation> {
    let granter_principal = build_sponsor_principal(dedup.chain_id().namespace(), 0xB9, check)?;
    let window = QuotaPeriodicWindow {
        period_duration_seconds: 3_600,
        period_spend_limit_units: total_spend_limit_units,
        period_remaining_units: remaining_units,
        period_reset_at_unix_seconds: expires_at_unix_seconds,
    };
    let view = match form {
        QuotaAllowanceFormDescriptor::PeriodicWindow => {
            QuotaAllowanceView::PeriodicWindow(PeriodicWindowQuotaView {
                chain_id: dedup.chain_id().clone(),
                granter_principal,
                grantee_principal: dedup.acting_identity().clone(),
                total_spend_limit_units,
                remaining_units,
                expires_at_unix_seconds,
                periodic_window: window,
            })
        }
        QuotaAllowanceFormDescriptor::AllowedActions => {
            QuotaAllowanceView::AllowedActions(AllowedActionsQuotaView {
                chain_id: dedup.chain_id().clone(),
                granter_principal,
                grantee_principal: dedup.acting_identity().clone(),
                total_spend_limit_units,
                remaining_units,
                expires_at_unix_seconds,
                allowed_actions,
            })
        }
        QuotaAllowanceFormDescriptor::PeriodicAllowedActions => {
            QuotaAllowanceView::PeriodicAllowedActions(PeriodicAllowedActionsQuotaView {
                chain_id: dedup.chain_id().clone(),
                granter_principal,
                grantee_principal: dedup.acting_identity().clone(),
                total_spend_limit_units,
                remaining_units,
                expires_at_unix_seconds,
                periodic_window: window,
                allowed_actions,
            })
        }
    };
    QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(
        |source| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(source),
        },
    )
}

pub(super) fn build_stage_key(
    salt: u8,
    issued_at_unix_millis: u64,
    check: SubmissionPortContractCheck,
) -> Result<ExecutionStageIdempotencyKey, SubmissionPortContractViolation> {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        correlation_id: [salt.wrapping_add(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [salt.wrapping_add(0x40); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IdempotencyPrimitive(err)),
    })
}

pub(super) fn build_fresh_port_payload(
    stage_key: ExecutionStageIdempotencyKey,
    signed_intent: SignedIntentProduct,
    tls_profile: TlsProfileDescriptor,
    sponsorship_envelope: Option<SponsorshipEnvelope>,
    quota_allowance: Option<QuotaAllowance>,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: stage_key,
        fencing_token: Some(FencingToken::initial()),
        input_fingerprint: None,
        envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
            signed_intent,
            tls_profile,
            sponsorship_envelope,
            quota_allowance,
        }),
    }
}

pub(super) fn build_keyed_port_payload(
    stage_key: ExecutionStageIdempotencyKey,
    deduplication_key: SubmissionDeduplicationKey,
    tls_profile: TlsProfileDescriptor,
    fencing_token: Option<FencingToken>,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: stage_key,
        fencing_token,
        input_fingerprint: None,
        envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
            deduplication_key,
            tls_profile,
        }),
    }
}
