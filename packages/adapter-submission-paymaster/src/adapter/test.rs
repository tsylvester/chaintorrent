//! Shared `#[cfg(test)]` harness, `TestPqChainFormsPort` substitute for `ChainFormsIdentifier::Pq`, and fixture builders for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{
    ChainPortSubstitute, ChainPortSubstituteConstructorParamsOverrides,
    build_chain_port_substitute_constructor_params,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides,
    build_clock_port_substitute_constructor_params,
};
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{
    AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsParams, admit_ml_dsa_87_settings,
};
use concrete_signature_p256::concrete::{P256SignatureConcrete, P256SignatureConcreteParams};
use concrete_signature_p256::settings::{
    AdmitP256SettingsDeps, AdmitP256SettingsParams, admit_p256_settings,
};
use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
use concrete_signature_secp256k1::declaration::{Secp256k1Declaration, Secp256k1DeclarationParams};
use concrete_signature_secp256k1::settings::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, admit_secp256k1_settings,
};
use entropy_port::call::{EntropyCallDeps, call_entropy};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    build_entropy_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute_constructor_params,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EIP712_HASH_BYTES,
    EvmSignedIntentView, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
    MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentView,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use submission_port::declaration::{
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
};
use submission_port::port::SubmissionFreshInput;

use super::interface::TestTransportFn;
use super::test_pq_chain_forms::TestPqChainFormsPort;
use super::{
    PaymasterSubmissionAdapterDeps, PaymasterSubmissionAdapterDepsOverrides,
    build_paymaster_submission_adapter_deps,
};

pub(super) struct TestInnerDepsBundle {
    pub(super) deps: PaymasterSubmissionAdapterDeps,
    pub(super) base_chain_sub: Arc<ChainPortSubstitute>,
}

pub(super) fn build_test_inner_deps_bundle() -> TestInnerDepsBundle {
    let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: 1,
        max_ceiling_millis: 60_000,
        max_attempts: 8,
    })
    .unwrap_or_else(|err| unreachable!("valid retry bounds: {err}"));
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(retry_bounds),
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .unwrap_or_else(|err| unreachable!("valid clock declaration: {err}"));
    let clock_sub = ClockPortSubstitute::try_new(build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl.clone()),
            initial_wall_unix_millis: Some(1_700_000_000_000),
            initial_monotonic_millis: Some(10_000),
            auto_step_millis: Some(0),
            ..Default::default()
        },
    ))
    .unwrap_or_else(|err| unreachable!("valid clock substitute: {err}"));
    let clock = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock_sub),
            },
        )]),
    };

    let store_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let store_decl = store_params.declaration.clone();
    let store_sub = IdempotencyStorePortSubstitute::try_new(store_params)
        .unwrap_or_else(|err| unreachable!("valid idempotency store substitute: {err}"));
    let store_handle: Arc<dyn idempotency_store_port::port::IIdempotencyStorePort> =
        Arc::new(store_sub);
    let idempotency_store = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_handle,
            },
        )]),
    };

    let entropy_sub: EntropyPortSubstitute =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let entropy_port_handle: Arc<dyn entropy_port::port::IEntropyPort> = Arc::new(entropy_sub);
    let entropy_deps = EntropyCallDeps {
        members: BTreeMap::from([(EntropyIdentifier::Os, entropy_port_handle)]),
    };
    let ml_dsa_settings = admit_ml_dsa_87_settings(
        &AdmitMlDsa87SettingsDeps {},
        AdmitMlDsa87SettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|err| unreachable!("valid ml-dsa-87 settings: {err}"));
    let ml_dsa_concrete =
        MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
            deps: MlDsa87SignatureConcreteDeps {
                entropy_deps,
                call_entropy,
            },
            settings: ml_dsa_settings.settings,
            inner_entropy_declaration: entropy_decl,
        })
        .unwrap_or_else(|err| unreachable!("valid ml-dsa-87 concrete: {err}"));
    let secp_settings = admit_secp256k1_settings(
        &AdmitSecp256k1SettingsDeps {},
        AdmitSecp256k1SettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|err| unreachable!("valid secp256k1 settings: {err}"));
    let secp_concrete = Secp256k1Concrete::new(Secp256k1ConcreteParams {
        declaration: Secp256k1Declaration::new(Secp256k1DeclarationParams {
            settings: secp_settings.settings,
        }),
    });
    let p256_settings = admit_p256_settings(
        &AdmitP256SettingsDeps {},
        AdmitP256SettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|err| unreachable!("valid p256 settings: {err}"));
    let p256_concrete = P256SignatureConcrete::new(P256SignatureConcreteParams {
        settings: p256_settings,
    });
    let ml_dsa_handle: Arc<dyn signature_port::port::ISignaturePort> = Arc::new(ml_dsa_concrete);
    let secp_handle: Arc<dyn signature_port::port::ISignaturePort> = Arc::new(secp_concrete);
    let p256_handle: Arc<dyn signature_port::port::ISignaturePort> = Arc::new(p256_concrete);
    let signature = SignatureCallDeps {
        members: BTreeMap::from([
            (SignatureIdentifier::MlDsa87, ml_dsa_handle),
            (SignatureIdentifier::Secp256k1, secp_handle),
            (SignatureIdentifier::P256, p256_handle),
        ]),
    };

    let evm_forms = EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams {
        settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
    });
    let evm_forms_handle: Arc<dyn IChainFormsPort> = Arc::new(evm_forms);
    let pq_forms_handle: Arc<dyn IChainFormsPort> = Arc::new(TestPqChainFormsPort);
    let chain_forms = ChainFormsCallDeps {
        members: BTreeMap::from([
            (ChainFormsIdentifier::Evm, evm_forms_handle),
            (ChainFormsIdentifier::Pq, pq_forms_handle),
        ]),
    };

    let base_chain_params = build_chain_port_substitute_constructor_params(
        ChainPortSubstituteConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..Default::default()
        },
    );
    let base_decl = base_chain_params.initial_state.member_declaration().clone();
    let base_chain_sub = Arc::new(ChainPortSubstitute::new(base_chain_params));
    let pq_chain_params = build_chain_port_substitute_constructor_params(
        ChainPortSubstituteConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..Default::default()
        },
    );
    let pq_decl = pq_chain_params.initial_state.member_declaration().clone();
    let pq_chain_sub = Arc::new(ChainPortSubstitute::new(pq_chain_params));
    let ordinal =
        ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams { ordinal: 0 })
            .unwrap_or_else(|err| unreachable!("valid ordinal 0: {err}"));
    let base_clone = Arc::clone(&base_chain_sub);
    let base_port: Arc<dyn chain_port::port::IChainPort> = base_clone;
    let pq_port: Arc<dyn chain_port::port::IChainPort> = pq_chain_sub;
    let base_reg = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
        endpoint_ordinal: ordinal,
        declaration: base_decl,
        port: base_port,
    })
    .unwrap_or_else(|err| unreachable!("valid base endpoint: {err}"));
    let pq_reg = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
        endpoint_ordinal: ordinal,
        declaration: pq_decl,
        port: pq_port,
    })
    .unwrap_or_else(|err| unreachable!("valid pq endpoint: {err}"));
    let chain = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![base_reg, pq_reg],
    })
    .unwrap_or_else(|err| unreachable!("valid chain call deps: {err}"));

    let deps = build_paymaster_submission_adapter_deps(
        clock,
        idempotency_store,
        signature,
        chain_forms,
        chain,
        PaymasterSubmissionAdapterDepsOverrides::default(),
    );
    TestInnerDepsBundle {
        deps,
        base_chain_sub,
    }
}

pub(super) fn build_test_inner_deps() -> PaymasterSubmissionAdapterDeps {
    build_test_inner_deps_bundle().deps
}

pub(super) fn conforming_test_transport() -> TestTransportFn {
    Arc::new(|_req_bytes, operation, namespace| {
        let ns_name = namespace.name();
        let tx_hex = "ab".repeat(BYTES64_IDENTIFIER_BYTES);
        let json = match operation {
            SubmissionOperationKind::SubmitIntent => format!(
                r#"{{"status":"submit_accepted","chain_namespace":"{ns_name}","tx_or_operation_id":"{tx_hex}","settlement_tier":"included","sponsorship_units_consumed":1}}"#
            ),
            SubmissionOperationKind::QueryReceipt => format!(
                r#"{{"status":"receipt_confirmed","chain_namespace":"{ns_name}","tx_or_operation_id":"{tx_hex}","settlement_tier":"settled","sponsorship_units_consumed":1}}"#
            ),
            SubmissionOperationKind::CompensateProvisional => format!(
                r#"{{"status":"provisional_compensated","chain_namespace":"{ns_name}","tx_or_operation_id":"{tx_hex}","settlement_tier":"included","sponsorship_units_consumed":0}}"#
            ),
            SubmissionOperationKind::FinalizeProvisional => format!(
                r#"{{"status":"provisional_finalized","chain_namespace":"{ns_name}","tx_or_operation_id":"{tx_hex}","settlement_tier":"settled","sponsorship_units_consumed":1}}"#
            ),
        };
        Ok(json.into_bytes())
    })
}

pub(super) fn make_base_plan(
    operation_kind: SubmissionOperationKind,
    payment_class: SubmissionPaymentClassForm,
    max_sponsor_units: u64,
) -> SubmissionPlanParameters {
    let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453,
    })
    .unwrap_or_else(|err| unreachable!("valid base chain id: {err}"));
    let is_sponsored = payment_class == SubmissionPaymentClassForm::ZeroPricedFreePath;
    SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
        funding_mode: if is_sponsored {
            SubmissionFundingMode::Sponsored
        } else {
            SubmissionFundingMode::SelfFunded
        },
        target_chain_id: chain_id,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        operation_kind,
        payment_class,
        sponsorship_envelope_form: if is_sponsored {
            Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
        } else {
            None
        },
        quota_allowance_form: None,
        tls_profile_form:
            protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        minimum_confirmation_tier: if is_sponsored {
            SettlementTierIdentifier::Included
        } else {
            SettlementTierIdentifier::Soft
        },
        finality_mode: if operation_kind == SubmissionOperationKind::QueryReceipt {
            SubmissionFinalityMode::Resumable
        } else {
            SubmissionFinalityMode::Compensable
        },
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        max_call_payload_bytes: 4_096,
        deadline_millis: 5_000,
        max_sponsor_units: if is_sponsored { max_sponsor_units } else { 0 },
    })
    .unwrap_or_else(|err| unreachable!("valid plan params: {err}"))
}

pub(super) fn make_base_fresh_input(
    action_kind: IntentActionKind,
    nonce_counter: u64,
    expires_at_unix_seconds: u64,
    max_sponsor_units: u64,
) -> (SubmissionFreshInput, SubmissionDeduplicationKey) {
    let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453,
    })
    .unwrap_or_else(|err| unreachable!("valid chain id: {err}"));
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: nonce_counter,
    })
    .unwrap_or_else(|err| unreachable!("valid nonce: {err}"));
    let view = SignedIntentView::EvmEip712(EvmSignedIntentView {
        chain_id: 8_453,
        target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        action_kind,
        intent_nonce,
        expires_at_unix_seconds,
        eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
        eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
        call_payload: vec![0xAA, 0xBB],
        signer_scheme: SignatureSchemeId::Secp256k1,
        signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
    });
    let dedup_key = SubmissionDeduplicationKey::from_signed_intent_view(&view)
        .unwrap_or_else(|err| unreachable!("valid dedup key: {err}"));
    let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
        view,
    })
    .unwrap_or_else(|err| unreachable!("valid signed intent: {err}"));
    let sponsor_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x77_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .unwrap_or_else(|err| unreachable!("valid sponsor principal: {err}"));
    let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        view: SponsorshipEnvelopeView {
            chain_id,
            sponsor_principal,
            beneficiary_principal: dedup_key.acting_identity().clone(),
            intent_nonce,
            unsigned_intent_digest: *dedup_key.unsigned_intent_commitment(),
            max_sponsor_units,
            valid_until_unix_seconds: expires_at_unix_seconds,
            sponsor_scheme: SignatureSchemeId::Secp256k1,
            sponsor_key_commitment: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
            sponsor_signature: vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES],
        },
    })
    .unwrap_or_else(|err| unreachable!("valid sponsorship: {err}"));
    let tls_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());
    (
        SubmissionFreshInput {
            signed_intent,
            tls_profile,
            sponsorship_envelope: Some(sponsorship),
            quota_allowance: None,
        },
        dedup_key,
    )
}

pub(super) fn make_exec_key(salt: u8) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        correlation_id: [salt; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [salt.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .unwrap_or_else(|err| unreachable!("valid execution key: {err}"))
}

pub(super) fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| unreachable!("valid tokio runtime: {err}"));
    rt.block_on(fut);
}
