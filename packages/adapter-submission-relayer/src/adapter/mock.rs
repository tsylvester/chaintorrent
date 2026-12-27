//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, standalone function mock, persisted fuzz regression fixtures, and `proptest` malformed wire-response generator for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallDepsOverrides, build_chain_forms_call_deps,
};
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParamsOverrides, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParamsOverrides, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};
use chain_port::declaration::{
    ChainAccessScopeOverrides, ChainMemberDeclarationOverrides, ChainOperation,
    build_chain_access_scope, build_chain_member_declaration,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port::IChainPort;
use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, build_idempotency_store_plan_params,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use signature_port::call::{
    SignatureCallDeps, SignatureCallDepsOverrides, build_signature_call_deps,
};
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionDeduplicationKeyConstructorParamsOverrides,
    SubmissionFinalityMode, SubmissionOperationKind, build_submission_deduplication_key,
};

use crate::settings::{
    DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS, DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS,
    DEFAULT_RELAYER_RESPONSE_BODY_BYTES, RelayerSubmissionSettings,
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_submission_settings,
};

use super::interface::{
    RelayerAdapterFuzzRegressionCase, RelayerChainTargetBinding,
    RelayerSubmissionAdapterConstructorParams, RelayerSubmissionAdapterInnerDeps,
    RelayerWireDecodeDeps, RelayerWireDecodeParams, RelayerWireDecodePayload,
    RelayerWireTransportRequest, RelayerWireTransportResponse,
};

const DEFAULT_MIN_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_ENDPOINT_URL: &str = "https://relayer.chaintorrent.example/v1/submit";

fn default_clock_declaration() -> clock_port::declaration::ClockDeclaration {
    build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides::default(),
            )),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    })
}

fn default_clock_deps() -> CallClockDeps {
    let declaration = default_clock_declaration();
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let member = build_wired_clock_member(
        Box::new(substitute),
        WiredClockMemberOverrides {
            declaration: Some(declaration),
        },
    );
    build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides {},
    )
}

fn default_idempotency_store_plan_params() -> IdempotencyStorePlanParams {
    build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
        admitted_operations: Some(BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ])),
        ..IdempotencyStorePlanParamsOverrides::default()
    })
}

fn default_idempotency_store_deps() -> IdempotencyStoreCallDeps {
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let member = build_idempotency_store_registered_member(
        Arc::new(substitute),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    })
}

fn default_post_admission_chain_ops() -> BTreeSet<ChainOperation> {
    let mut ops = BTreeSet::new();
    for op in ChainOperation::ALL {
        if op != ChainOperation::ReadServiceDeclaration {
            ops.insert(op);
        }
    }
    ops
}

fn default_chain_endpoint(identifier: ChainIdentifier) -> ChainRegisteredEndpoint {
    let access_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(identifier),
        allowed_operations: Some(default_post_admission_chain_ops()),
        ..ChainAccessScopeOverrides::default()
    });
    let declaration = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(identifier),
        access_scope: Some(access_scope),
        ..ChainMemberDeclarationOverrides::default()
    });
    let substitute = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(identifier),
        ..ChainPortSubstituteOverrides::default()
    });
    let port: Arc<dyn IChainPort> = Arc::new(substitute);
    let endpoint_ordinal =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    build_chain_registered_endpoint(
        port,
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(endpoint_ordinal),
            declaration: Some(declaration),
        },
    )
}

fn default_chain_deps() -> ChainCallDeps {
    build_chain_call_deps(
        vec![
            default_chain_endpoint(ChainIdentifier::Base),
            default_chain_endpoint(ChainIdentifier::ChainPq),
        ],
        ChainCallDepsConstructorParamsOverrides,
    )
}

fn default_chain_targets() -> BTreeMap<Caip2ChainNamespace, RelayerChainTargetBinding> {
    let primary =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    BTreeMap::from([
        (
            Caip2ChainNamespace::Eip155,
            RelayerChainTargetBinding {
                identifier: ChainIdentifier::Base,
                endpoint_ordinal: primary,
            },
        ),
        (
            Caip2ChainNamespace::ChainPq,
            RelayerChainTargetBinding {
                identifier: ChainIdentifier::ChainPq,
                endpoint_ordinal: primary,
            },
        ),
    ])
}

/// Fieldless overrides struct for [`build_relayer_wire_decode_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerWireDecodeDepsOverrides {}

/// Builds [`RelayerWireDecodeDeps`].
#[must_use]
pub fn build_relayer_wire_decode_deps(
    _overrides: RelayerWireDecodeDepsOverrides,
) -> RelayerWireDecodeDeps {
    RelayerWireDecodeDeps {}
}

/// Optional field overrides for [`build_relayer_wire_decode_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayerWireDecodeParamsOverrides {
    /// Optional replacement [`SubmissionOperationKind`].
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement [`SubmissionFinalityMode`].
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement minimum [`SettlementTierIdentifier`].
    pub minimum_confirmation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement `max_response_body_bytes`.
    pub max_response_body_bytes: Option<usize>,
    /// Optional replacement `max_sponsor_units`.
    pub max_sponsor_units: Option<u64>,
    /// Optional replacement `min_observed_at_unix_millis`.
    pub min_observed_at_unix_millis: Option<u64>,
}

/// Builds valid [`RelayerWireDecodeParams`].
#[must_use]
pub fn build_relayer_wire_decode_params(
    overrides: RelayerWireDecodeParamsOverrides,
) -> RelayerWireDecodeParams {
    RelayerWireDecodeParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
        minimum_confirmation_tier: overrides
            .minimum_confirmation_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        max_response_body_bytes: overrides
            .max_response_body_bytes
            .unwrap_or(DEFAULT_RELAYER_RESPONSE_BODY_BYTES),
        max_sponsor_units: overrides
            .max_sponsor_units
            .unwrap_or(DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS),
        min_observed_at_unix_millis: overrides
            .min_observed_at_unix_millis
            .unwrap_or(DEFAULT_MIN_OBSERVED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_relayer_wire_decode_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerWireDecodePayloadOverrides {
    /// Optional replacement HTTP status code (`200` by default).
    pub http_status_code: Option<u16>,
}

/// Builds [`RelayerWireDecodePayload`] over handed `raw_body: &'a [u8]`.
#[must_use]
pub fn build_relayer_wire_decode_payload<'a>(
    raw_body: &'a [u8],
    overrides: RelayerWireDecodePayloadOverrides,
) -> RelayerWireDecodePayload<'a> {
    RelayerWireDecodePayload {
        http_status_code: overrides.http_status_code.unwrap_or(200_u16),
        raw_body,
    }
}

/// Optional field overrides for [`build_relayer_chain_target_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerChainTargetBindingOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
}

/// Builds valid [`RelayerChainTargetBinding`].
#[must_use]
pub fn build_relayer_chain_target_binding(
    overrides: RelayerChainTargetBindingOverrides,
) -> RelayerChainTargetBinding {
    RelayerChainTargetBinding {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_relayer_submission_adapter_inner_deps`].
#[derive(Default)]
pub struct RelayerSubmissionAdapterInnerDepsOverrides {
    /// Optional replacement [`CallClockDeps`].
    pub clock_deps: Option<CallClockDeps>,
    /// Optional replacement [`ClockIdentifier`].
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional replacement [`ClockAuthorityScope`].
    pub clock_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub idempotency_store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SignatureCallDeps`].
    pub signature_deps: Option<SignatureCallDeps>,
    /// Optional replacement [`ChainFormsCallDeps`].
    pub chain_forms_deps: Option<ChainFormsCallDeps>,
    /// Optional replacement [`ChainCallDeps`].
    pub chain_deps: Option<ChainCallDeps>,
    /// Optional replacement `chain_targets` map.
    pub chain_targets: Option<BTreeMap<Caip2ChainNamespace, RelayerChainTargetBinding>>,
}

/// Builds valid [`RelayerSubmissionAdapterInnerDeps`] backed by `port_substitute`s for `clock`, `idempotency-store`, and `chain`.
#[must_use]
pub fn build_relayer_submission_adapter_inner_deps(
    overrides: RelayerSubmissionAdapterInnerDepsOverrides,
) -> RelayerSubmissionAdapterInnerDeps {
    RelayerSubmissionAdapterInnerDeps {
        clock_deps: overrides.clock_deps.unwrap_or_else(default_clock_deps),
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_authority_scope: overrides
            .clock_authority_scope
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        idempotency_store_deps: overrides
            .idempotency_store_deps
            .unwrap_or_else(default_idempotency_store_deps),
        idempotency_store_call_params: overrides.idempotency_store_call_params.unwrap_or_else(
            || {
                build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                    identifier: Some(IdempotencyStoreIdentifier::Redb),
                    plan_params: Some(default_idempotency_store_plan_params()),
                })
            },
        ),
        signature_deps: overrides
            .signature_deps
            .unwrap_or_else(|| build_signature_call_deps(SignatureCallDepsOverrides::default())),
        chain_forms_deps: overrides.chain_forms_deps.unwrap_or_else(|| {
            build_chain_forms_call_deps(BTreeMap::new(), ChainFormsCallDepsOverrides {})
        }),
        chain_deps: overrides.chain_deps.unwrap_or_else(default_chain_deps),
        chain_targets: overrides
            .chain_targets
            .unwrap_or_else(default_chain_targets),
    }
}

/// Optional field overrides for [`build_relayer_submission_adapter_constructor_params`].
#[derive(Default)]
pub struct RelayerSubmissionAdapterConstructorParamsOverrides {
    /// Optional replacement [`RelayerSubmissionSettings`].
    pub settings: Option<RelayerSubmissionSettings>,
    /// Optional replacement [`SubmissionFinalityMode`].
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement [`RelayerSubmissionAdapterInnerDeps`].
    pub inner_deps: Option<RelayerSubmissionAdapterInnerDeps>,
}

/// Builds valid [`RelayerSubmissionAdapterConstructorParams`].
#[must_use]
pub fn build_relayer_submission_adapter_constructor_params(
    overrides: RelayerSubmissionAdapterConstructorParamsOverrides,
) -> RelayerSubmissionAdapterConstructorParams {
    RelayerSubmissionAdapterConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_relayer_submission_settings(
                RelayerSubmissionSettingsConstructorParamsOverrides::default(),
            )
        }),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
        inner_deps: overrides.inner_deps.unwrap_or_else(|| {
            build_relayer_submission_adapter_inner_deps(
                RelayerSubmissionAdapterInnerDepsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_relayer_wire_transport_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayerWireTransportRequestOverrides {
    /// Optional replacement `endpoint_url`.
    pub endpoint_url: Option<String>,
    /// Optional replacement [`SubmissionOperationKind`].
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement [`SubmissionFinalityMode`].
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement `deadline_millis`.
    pub deadline_millis: Option<u64>,
    /// Optional replacement `max_response_body_bytes`.
    pub max_response_body_bytes: Option<usize>,
    /// Optional replacement `framed_request_bytes`.
    pub framed_request_bytes: Option<Vec<u8>>,
}

/// Builds valid [`RelayerWireTransportRequest`].
#[must_use]
pub fn build_relayer_wire_transport_request(
    overrides: RelayerWireTransportRequestOverrides,
) -> RelayerWireTransportRequest {
    RelayerWireTransportRequest {
        endpoint_url: overrides
            .endpoint_url
            .unwrap_or_else(|| DEFAULT_ENDPOINT_URL.to_owned()),
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        deadline_millis: overrides
            .deadline_millis
            .unwrap_or(DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS),
        max_response_body_bytes: overrides
            .max_response_body_bytes
            .unwrap_or(DEFAULT_RELAYER_RESPONSE_BODY_BYTES),
        framed_request_bytes: overrides.framed_request_bytes.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_relayer_wire_transport_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayerWireTransportResponseOverrides {
    /// Optional replacement `http_status_code`.
    pub http_status_code: Option<u16>,
    /// Optional replacement `raw_body`.
    pub raw_body: Option<Vec<u8>>,
}

/// Builds valid [`RelayerWireTransportResponse`].
#[must_use]
pub fn build_relayer_wire_transport_response(
    overrides: RelayerWireTransportResponseOverrides,
) -> RelayerWireTransportResponse {
    RelayerWireTransportResponse {
        http_status_code: overrides.http_status_code.unwrap_or(200_u16),
        raw_body: overrides.raw_body.unwrap_or_else(|| {
            serde_json::json!({
                "schema_version": "v1",
                "status": "absent",
                "observed_at_unix_millis": DEFAULT_MIN_OBSERVED_AT_UNIX_MILLIS,
            })
            .to_string()
            .into_bytes()
        }),
    }
}

/// Optional field overrides for [`build_relayer_adapter_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayerAdapterFuzzRegressionCaseOverrides {
    /// Optional replacement `http_status_code`.
    pub http_status_code: Option<u16>,
    /// Optional replacement `raw_body`.
    pub raw_body: Option<Vec<u8>>,
}

/// Builds valid [`RelayerAdapterFuzzRegressionCase`].
#[must_use]
pub fn build_relayer_adapter_fuzz_regression_case(
    overrides: RelayerAdapterFuzzRegressionCaseOverrides,
) -> RelayerAdapterFuzzRegressionCase {
    RelayerAdapterFuzzRegressionCase {
        http_status_code: overrides.http_status_code.unwrap_or(200_u16),
        raw_body: overrides.raw_body.unwrap_or_default(),
    }
}
