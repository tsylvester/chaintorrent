//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, standalone decoder mock, shrinking malformed wire-response generator, and persisted fuzz-regression corpus for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ObservedServiceSettlement;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::call::{
    ChainCallDeps, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParamsOverrides,
    build_chain_endpoint_ordinal,
};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use proptest::prelude::{Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use submission_port::declaration::{SubmissionFinalityMode, SubmissionOperationKind};

use crate::settings::{
    DEFAULT_MAX_WIRE_RESPONSE_BYTES, PaymasterSubmissionSettings,
    PaymasterSubmissionSettingsOverrides, build_paymaster_submission_settings,
};

use super::interface::{
    DecodePaymasterWireResponseDeps, PaymasterAdapterFuzzRegressionCase,
    PaymasterSubmissionAdapterDeps, PaymasterSubmissionAdapterParams, PaymasterWireResponse,
    PaymasterWireResponseBytesStrategy, PaymasterWireResponseDecodeReturn,
    PaymasterWireResponseKind, PaymasterWireResponseParams,
};

/// Optional field overrides for [`build_paymaster_submission_adapter_deps`] (zero overridable fields because all five inner `*CallDeps` tables are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionAdapterDepsOverrides {}

/// Builds [`PaymasterSubmissionAdapterDeps`] from handed inner family-call dependency tables.
#[must_use]
pub fn build_paymaster_submission_adapter_deps(
    clock: CallClockDeps,
    idempotency_store: IdempotencyStoreCallDeps,
    signature: SignatureCallDeps,
    chain_forms: ChainFormsCallDeps,
    chain: ChainCallDeps,
    _overrides: PaymasterSubmissionAdapterDepsOverrides,
) -> PaymasterSubmissionAdapterDeps {
    PaymasterSubmissionAdapterDeps {
        clock,
        idempotency_store,
        signature,
        chain_forms,
        chain,
    }
}

/// Optional field overrides for [`build_paymaster_submission_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionAdapterParamsOverrides {
    /// Override for `settings`.
    pub settings: Option<PaymasterSubmissionSettings>,
    /// Override for `finality_mode`.
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Override for `clock_identifier`.
    pub clock_identifier: Option<ClockIdentifier>,
    /// Override for `clock_authority_scope`.
    pub clock_authority_scope: Option<ClockAuthorityScope>,
    /// Override for `idempotency_store_identifier`.
    pub idempotency_store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Override for `idempotency_store_plan_params`.
    pub idempotency_store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Override for `signature_identifiers`.
    pub signature_identifiers: Option<BTreeMap<SignatureSchemeId, SignatureIdentifier>>,
    /// Override for `chain_forms_identifiers`.
    pub chain_forms_identifiers: Option<BTreeMap<Caip2ChainNamespace, ChainFormsIdentifier>>,
    /// Override for `chain_identifiers`.
    pub chain_identifiers: Option<BTreeMap<Caip2ChainNamespace, ChainIdentifier>>,
    /// Override for `chain_endpoint_ordinal`.
    pub chain_endpoint_ordinal: Option<ChainEndpointOrdinal>,
}

/// Builds valid [`PaymasterSubmissionAdapterParams`] covering both `Base` (`Eip155`) and `Chain_PQ` (`ChainPq`) namespaces and admitted signature schemes.
#[must_use]
pub fn build_paymaster_submission_adapter_params(
    overrides: PaymasterSubmissionAdapterParamsOverrides,
) -> PaymasterSubmissionAdapterParams {
    let idempotency_store_plan_params =
        overrides.idempotency_store_plan_params.unwrap_or_else(|| {
            IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
                namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
                    namespace: Some("submission.paymaster.stage".to_owned()),
                }),
                timing_policy: build_retention_and_lease_policy(
                    RetentionAndLeasePolicyOverrides::default(),
                ),
                primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                additional_tables: BTreeSet::new(),
                primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                additional_operations: BTreeSet::from([
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                    IdempotencyStoreOperationKind::RenewStageLease,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                ]),
            })
        });

    PaymasterSubmissionAdapterParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default())
        }),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_authority_scope: overrides
            .clock_authority_scope
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        idempotency_store_identifier: overrides
            .idempotency_store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        idempotency_store_plan_params,
        signature_identifiers: overrides.signature_identifiers.unwrap_or_else(|| {
            BTreeMap::from([
                (SignatureSchemeId::Ed25519, SignatureIdentifier::Ed25519),
                (SignatureSchemeId::Secp256k1, SignatureIdentifier::Secp256k1),
                (SignatureSchemeId::EcdsaP256, SignatureIdentifier::P256),
                (SignatureSchemeId::EcdsaP384, SignatureIdentifier::P384),
                (SignatureSchemeId::MlDsa65, SignatureIdentifier::MlDsa65),
                (SignatureSchemeId::MlDsa87, SignatureIdentifier::MlDsa87),
                (
                    SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
                    SignatureIdentifier::CompositeMlDsa65P384,
                ),
                (
                    SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                    SignatureIdentifier::CompositeMlDsa87P384,
                ),
            ])
        }),
        chain_forms_identifiers: overrides.chain_forms_identifiers.unwrap_or_else(|| {
            BTreeMap::from([
                (Caip2ChainNamespace::Eip155, ChainFormsIdentifier::Evm),
                (Caip2ChainNamespace::ChainPq, ChainFormsIdentifier::Pq),
            ])
        }),
        chain_identifiers: overrides.chain_identifiers.unwrap_or_else(|| {
            BTreeMap::from([
                (Caip2ChainNamespace::Eip155, ChainIdentifier::Base),
                (Caip2ChainNamespace::ChainPq, ChainIdentifier::ChainPq),
            ])
        }),
        chain_endpoint_ordinal: overrides.chain_endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_decode_paymaster_wire_response_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodePaymasterWireResponseDepsOverrides {}

/// Builds [`DecodePaymasterWireResponseDeps`].
#[must_use]
pub fn build_decode_paymaster_wire_response_deps(
    _overrides: DecodePaymasterWireResponseDepsOverrides,
) -> DecodePaymasterWireResponseDeps {
    DecodePaymasterWireResponseDeps {}
}

/// Optional field overrides for [`build_paymaster_wire_response_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterWireResponseParamsOverrides {
    /// Override for `operation`.
    pub operation: Option<SubmissionOperationKind>,
    /// Override for `expected_chain_namespace`.
    pub expected_chain_namespace: Option<Caip2ChainNamespace>,
    /// Override for `max_wire_response_bytes`.
    pub max_wire_response_bytes: Option<usize>,
}

/// Builds valid [`PaymasterWireResponseParams`].
#[must_use]
pub fn build_paymaster_wire_response_params(
    overrides: PaymasterWireResponseParamsOverrides,
) -> PaymasterWireResponseParams {
    PaymasterWireResponseParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        expected_chain_namespace: overrides
            .expected_chain_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        max_wire_response_bytes: overrides
            .max_wire_response_bytes
            .unwrap_or(DEFAULT_MAX_WIRE_RESPONSE_BYTES),
    }
}

/// Optional field overrides for [`build_paymaster_wire_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterWireResponseOverrides {
    /// Override for `kind`.
    pub kind: Option<PaymasterWireResponseKind>,
    /// Override for `tx_or_operation_id` (`Some(None)` clears it).
    pub tx_or_operation_id: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Override for `settlement_tier` (`Some(None)` clears it).
    pub settlement_tier: Option<Option<SettlementTierIdentifier>>,
    /// Override for `sponsorship_units_consumed` (`Some(None)` clears it).
    pub sponsorship_units_consumed: Option<Option<u64>>,
    /// Override for `observed_settlement` (`Some(None)` clears it).
    pub observed_settlement: Option<Option<ObservedServiceSettlement>>,
}

/// Builds a valid [`PaymasterWireResponse`] defaulting to `SubmitAccepted`.
#[must_use]
pub fn build_paymaster_wire_response(
    overrides: PaymasterWireResponseOverrides,
) -> PaymasterWireResponse {
    PaymasterWireResponse {
        kind: overrides
            .kind
            .unwrap_or(PaymasterWireResponseKind::SubmitAccepted),
        tx_or_operation_id: overrides
            .tx_or_operation_id
            .unwrap_or(Some([0xAB_u8; BYTES64_IDENTIFIER_BYTES])),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(Some(SettlementTierIdentifier::Included)),
        sponsorship_units_consumed: overrides.sponsorship_units_consumed.unwrap_or(Some(1_u64)),
        observed_settlement: overrides.observed_settlement.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_paymaster_adapter_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterAdapterFuzzRegressionCaseOverrides {
    /// Override for `label`.
    pub label: Option<&'static str>,
    /// Override for `params`.
    pub params: Option<PaymasterWireResponseParams>,
    /// Override for `raw_input`.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`PaymasterAdapterFuzzRegressionCase`] with optional overrides.
#[must_use]
pub fn build_paymaster_adapter_fuzz_regression_case(
    overrides: PaymasterAdapterFuzzRegressionCaseOverrides,
) -> PaymasterAdapterFuzzRegressionCase {
    PaymasterAdapterFuzzRegressionCase {
        label: overrides.label.unwrap_or("empty_wire_response"),
        params: overrides.params.unwrap_or_else(|| {
            build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides::default())
        }),
        raw_input: overrides.raw_input.unwrap_or_default(),
    }
}

/// Standalone function mock matching [`super::interface::DecodePaymasterWireResponseFn`].
pub fn mock_decode_paymaster_wire_response(
    _deps: &DecodePaymasterWireResponseDeps,
    _params: PaymasterWireResponseParams,
    _raw_bytes: &[u8],
) -> PaymasterWireResponseDecodeReturn {
    Ok(build_paymaster_wire_response(
        PaymasterWireResponseOverrides::default(),
    ))
}

/// Shrinking `proptest` generator emitting malformed paymaster wire-response byte frames for boundary decoder and fuzz testing.
pub fn arb_malformed_paymaster_wire_response_bytes() -> PaymasterWireResponseBytesStrategy {
    prop_oneof![
        // Empty payload
        proptest::strategy::Just(Vec::new()),
        // Invalid UTF-8 / truncated JSON
        proptest::collection::vec(any::<u8>(), 1..=64).prop_map(|mut bytes| {
            bytes[0] = 0xFF;
            bytes
        }),
        // Non-object JSON roots
        prop_oneof![
            proptest::strategy::Just(b"[]".to_vec()),
            proptest::strategy::Just(b"null".to_vec()),
            proptest::strategy::Just(b"42".to_vec()),
            proptest::strategy::Just(b"\"submit_accepted\"".to_vec()),
        ],
        // Unknown status / missing required fields
        prop_oneof![
            proptest::strategy::Just(br#"{"status":"unknown_status"}"#.to_vec()),
            proptest::strategy::Just(br#"{"status":"submit_accepted"}"#.to_vec()),
            proptest::strategy::Just(
                br#"{"status":"submit_accepted","tx_or_operation_id":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","settlement_tier":"included","sponsorship_units_consumed":1}"#.to_vec()
            ),
            proptest::strategy::Just(
                br#"{"http_status":503,"status":"submit_accepted"}"#.to_vec()
            ),
            proptest::strategy::Just(
                br#"{"status":"submit_accepted","tx_or_operation_id":"zz","settlement_tier":"included","sponsorship_units_consumed":1}"#.to_vec()
            ),
            proptest::strategy::Just(
                br#"{"status":"submit_accepted","tx_or_operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","settlement_tier":"included","sponsorship_units_consumed":999999999999999}"#.to_vec()
            ),
        ],
    ]
    .boxed()
}

/// Returns the persisted fuzz-regression fixtures replayed by unit tests against [`super::decode_paymaster_wire_response`].
#[must_use]
pub fn paymaster_adapter_fuzz_regression_cases() -> Vec<PaymasterAdapterFuzzRegressionCase> {
    let default_params =
        build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides::default());
    let pq_params = build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides {
        expected_chain_namespace: Some(Caip2ChainNamespace::ChainPq),
        ..Default::default()
    });
    let query_params = build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides {
        operation: Some(SubmissionOperationKind::QueryReceipt),
        ..Default::default()
    });

    vec![
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("empty_wire_response"),
            params: Some(default_params),
            raw_input: Some(Vec::new()),
        }),
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("oversized_wire_response"),
            params: Some(PaymasterWireResponseParams {
                max_wire_response_bytes: 32,
                ..default_params
            }),
            raw_input: Some(vec![b'{'; 33]),
        }),
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("all_zero_tx_id_refused"),
            params: Some(default_params),
            raw_input: Some(
                br#"{"status":"submit_accepted","chain_namespace":"eip155","tx_or_operation_id":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","settlement_tier":"included","sponsorship_units_consumed":1}"#.to_vec(),
            ),
        }),
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("http_502_error_frame"),
            params: Some(default_params),
            raw_input: Some(br#"{"http_status":502,"error":"bad_gateway"}"#.to_vec()),
        }),
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("pq_invalid_canonical_frame_hex"),
            params: Some(pq_params),
            raw_input: Some(
                br#"{"status":"submit_accepted","chain_namespace":"chainpq","canonical_frame_hex":"deadbeef"}"#.to_vec(),
            ),
        }),
        build_paymaster_adapter_fuzz_regression_case(PaymasterAdapterFuzzRegressionCaseOverrides {
            label: Some("observed_refusal_missing_fact"),
            params: Some(query_params),
            raw_input: Some(
                br#"{"status":"observed_refusal","chain_namespace":"eip155"}"#.to_vec(),
            ),
        }),
    ]
}
