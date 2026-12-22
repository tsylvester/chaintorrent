//! Reusable `test-support` `<Type>Overrides` structs, `build_*` builders, and function mock re-exports for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EntitlementIdFormDescriptor,
    EvmBytes20PrincipalViewOverrides, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentIdentifier, PaymentInputFormDescriptor, PaymentMemberDeclaration,
    PaymentMemberDeclarationOverrides, build_payment_member_declaration,
};

use super::interface::{
    AdvancePaymentClockParams, AdvancePaymentClockPayload, PaymentAccountAssetKey,
    PaymentAccountBalanceUpdated, PaymentClockAdvanced, PaymentPortSubstitute,
    PaymentPortSubstituteConstructorParams, PaymentServiceStateTransitioned,
    PaymentSubstituteServiceState, SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
    SetPaymentAccountBalanceParams, SetPaymentAccountBalancePayload,
    TransitionPaymentServiceStateParams, TransitionPaymentServiceStatePayload,
};
use super::interface_substitute::PaymentSubstituteState;

pub use super::mock_control::{
    InspectPaymentSubstituteParamsOverrides, InspectPaymentSubstitutePayloadOverrides,
    PaymentSettlementTierUpdatedOverrides, PaymentSubstituteSnapshotOverrides,
    ResumablePaymentSeededOverrides, SeedResumablePaymentParamsOverrides,
    SeedResumablePaymentPayloadOverrides, SetPaymentSettlementTierParamsOverrides,
    SetPaymentSettlementTierPayloadOverrides, build_inspect_payment_substitute_params,
    build_inspect_payment_substitute_payload, build_payment_settlement_tier_updated,
    build_payment_substitute_snapshot, build_resumable_payment_seeded,
    build_seed_resumable_payment_params, build_seed_resumable_payment_payload,
    build_set_payment_settlement_tier_params, build_set_payment_settlement_tier_payload,
};

pub use super::mock_contract::{
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    ConfigurePortContractBalanceParamsOverrides, ConfigurePortContractBalancePayloadOverrides,
    PaymentPortContractReportOverrides, PaymentPortContractRunnerDepsOverrides,
    PaymentPortContractRunnerParamsOverrides, PaymentPortContractRunnerPayloadOverrides,
    PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparePaymentPortContractSubjectParamsOverrides,
    PreparePaymentPortContractSubjectPayloadOverrides, PreparedPaymentPortContractSubjectOverrides,
    QueryPortContractBalanceParamsOverrides, QueryPortContractBalancePayloadOverrides,
    build_advance_port_contract_clock_params, build_advance_port_contract_clock_payload,
    build_configure_port_contract_balance_params, build_configure_port_contract_balance_payload,
    build_payment_port_contract_report, build_payment_port_contract_runner_deps,
    build_payment_port_contract_runner_params, build_payment_port_contract_runner_payload,
    build_payment_substitute_subject_factory,
    build_payment_substitute_subject_factory_constructor_params,
    build_prepare_payment_port_contract_subject_params,
    build_prepare_payment_port_contract_subject_payload,
    build_prepared_payment_port_contract_subject, build_query_port_contract_balance_params,
    build_query_port_contract_balance_payload, mock_run_payment_port_contract,
};

pub(super) const DEFAULT_SUBSTITUTE_UNIX_SECONDS: u64 = 1_700_000_000_u64;
pub(super) const DEFAULT_UNSEEDED_BUYER_BALANCE: u128 = 100_000_000_000_u128;
pub(super) const DEFAULT_NATIVE_ASSET_KEY: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x71_u8; BYTES64_IDENTIFIER_BYTES];
const DEFAULT_DIGEST_KEY_FILL: u8 = 0x5B_u8;
const DEFAULT_CLOCK_DELTA_SECONDS: u64 = 120_u64;
const DEFAULT_UPDATED_BALANCE: u128 = 5_000_000_u128;

pub(super) fn build_default_digest_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_DIGEST_KEY_FILL;
            SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES
        ]),
    })
}

pub(super) fn build_default_substitute_declaration() -> PaymentMemberDeclaration {
    let mut decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let freeze_form = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let _ = decl.accepted_input_forms.insert(freeze_form);
    let _ = decl
        .emitted_output_forms
        .insert(freeze_form.expected_output_form(SettlementOutcomeRecordVersion::V1));
    decl
}

pub(super) fn default_buyer_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

pub(super) fn default_seller_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

/// Optional field overrides for [`build_payment_account_asset_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentAccountAssetKeyOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement `CAIP-19` `bytes64` `asset_key`.
    pub asset_key: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`PaymentAccountAssetKey`].
#[must_use]
pub fn build_payment_account_asset_key(
    overrides: PaymentAccountAssetKeyOverrides,
) -> PaymentAccountAssetKey {
    PaymentAccountAssetKey {
        principal: overrides.principal.unwrap_or_else(default_buyer_principal),
        asset_key: overrides.asset_key.unwrap_or(DEFAULT_NATIVE_ASSET_KEY),
    }
}

/// Optional field overrides for [`build_payment_port_substitute_constructor_params`] and [`build_payment_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PaymentPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`PaymentMemberDeclaration`].
    pub declaration: Option<PaymentMemberDeclaration>,
    /// Optional replacement initial [`PaymentSubstituteServiceState`].
    pub initial_state: Option<PaymentSubstituteServiceState>,
    /// Optional replacement `initial_unix_seconds`.
    pub initial_unix_seconds: Option<u64>,
    /// Optional replacement `observed_settlement_tier`.
    pub observed_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `default_unseeded_buyer_balance`.
    pub default_unseeded_buyer_balance: Option<u128>,
    /// Optional replacement initial account balance map.
    pub initial_balances: Option<BTreeMap<PaymentAccountAssetKey, u128>>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub digest_key: Option<SecretWrapper>,
}

/// Builds valid [`PaymentPortSubstituteConstructorParams`].
#[must_use]
pub fn build_payment_port_substitute_constructor_params(
    overrides: PaymentPortSubstituteConstructorParamsOverrides,
) -> PaymentPortSubstituteConstructorParams {
    PaymentPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        initial_state: overrides
            .initial_state
            .unwrap_or(PaymentSubstituteServiceState::Healthy),
        initial_unix_seconds: overrides
            .initial_unix_seconds
            .unwrap_or(DEFAULT_SUBSTITUTE_UNIX_SECONDS),
        observed_settlement_tier: overrides
            .observed_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Settled),
        default_unseeded_buyer_balance: overrides
            .default_unseeded_buyer_balance
            .unwrap_or(DEFAULT_UNSEEDED_BUYER_BALANCE),
        initial_balances: overrides.initial_balances.unwrap_or_default(),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(build_default_digest_key),
    }
}

/// Builds a real stateful [`PaymentPortSubstitute`] from valid overrides without panicking.
#[must_use]
pub fn build_payment_port_substitute(
    overrides: PaymentPortSubstituteConstructorParamsOverrides,
) -> PaymentPortSubstitute {
    let params = build_payment_port_substitute_constructor_params(overrides);
    match PaymentPortSubstitute::try_new(params) {
        Ok(sub) => sub,
        Err(_) => PaymentPortSubstitute {
            declaration: build_default_substitute_declaration(),
            digest_key: build_default_digest_key(),
            default_unseeded_buyer_balance: DEFAULT_UNSEEDED_BUYER_BALANCE,
            configured_amount_bounds: None,
            state: Arc::new(Mutex::new(PaymentSubstituteState {
                active_state: PaymentSubstituteServiceState::Healthy,
                current_unix_seconds: DEFAULT_SUBSTITUTE_UNIX_SECONDS,
                observed_settlement_tier: SettlementTierIdentifier::Settled,
                balances: BTreeMap::new(),
                locks: BTreeMap::new(),
                executions: BTreeMap::new(),
                resumable_templates: BTreeMap::new(),
                resumable_by_lock: BTreeMap::new(),
                spent_intent_replay_keys: BTreeSet::new(),
                spent_delivery_intervals: BTreeSet::new(),
            })),
        },
    }
}

/// Optional field overrides for [`build_transition_payment_service_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionPaymentServiceStateParamsOverrides {
    /// Optional replacement `target_state`.
    pub target_state: Option<PaymentSubstituteServiceState>,
}

/// Builds valid [`TransitionPaymentServiceStateParams`].
#[must_use]
pub const fn build_transition_payment_service_state_params(
    overrides: TransitionPaymentServiceStateParamsOverrides,
) -> TransitionPaymentServiceStateParams {
    TransitionPaymentServiceStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => PaymentSubstituteServiceState::Healthy,
        },
    }
}

/// Empty overrides for [`build_transition_payment_service_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionPaymentServiceStatePayloadOverrides {}

/// Builds valid [`TransitionPaymentServiceStatePayload`].
#[must_use]
pub const fn build_transition_payment_service_state_payload(
    _overrides: TransitionPaymentServiceStatePayloadOverrides,
) -> TransitionPaymentServiceStatePayload {
    TransitionPaymentServiceStatePayload {}
}

/// Optional field overrides for [`build_payment_service_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentServiceStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<PaymentSubstituteServiceState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<PaymentSubstituteServiceState>,
}

/// Builds valid [`PaymentServiceStateTransitioned`].
#[must_use]
pub const fn build_payment_service_state_transitioned(
    overrides: PaymentServiceStateTransitionedOverrides,
) -> PaymentServiceStateTransitioned {
    PaymentServiceStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => PaymentSubstituteServiceState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => PaymentSubstituteServiceState::BackendOffline,
        },
    }
}

/// Optional field overrides for [`build_advance_payment_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePaymentClockParamsOverrides {
    /// Optional replacement `delta_seconds`.
    pub delta_seconds: Option<u64>,
}

/// Builds valid [`AdvancePaymentClockParams`].
#[must_use]
pub const fn build_advance_payment_clock_params(
    overrides: AdvancePaymentClockParamsOverrides,
) -> AdvancePaymentClockParams {
    AdvancePaymentClockParams {
        delta_seconds: match overrides.delta_seconds {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_SECONDS,
        },
    }
}

/// Empty overrides for [`build_advance_payment_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePaymentClockPayloadOverrides {}

/// Builds valid [`AdvancePaymentClockPayload`].
#[must_use]
pub const fn build_advance_payment_clock_payload(
    _overrides: AdvancePaymentClockPayloadOverrides,
) -> AdvancePaymentClockPayload {
    AdvancePaymentClockPayload {}
}

/// Optional field overrides for [`build_payment_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentClockAdvancedOverrides {
    /// Optional replacement `previous_unix_seconds`.
    pub previous_unix_seconds: Option<u64>,
    /// Optional replacement `current_unix_seconds`.
    pub current_unix_seconds: Option<u64>,
}

/// Builds valid [`PaymentClockAdvanced`].
#[must_use]
pub const fn build_payment_clock_advanced(
    overrides: PaymentClockAdvancedOverrides,
) -> PaymentClockAdvanced {
    let previous_unix_seconds = match overrides.previous_unix_seconds {
        Some(v) => v,
        None => DEFAULT_SUBSTITUTE_UNIX_SECONDS,
    };
    let current_unix_seconds = match overrides.current_unix_seconds {
        Some(v) => v,
        None => previous_unix_seconds.saturating_add(DEFAULT_CLOCK_DELTA_SECONDS),
    };
    PaymentClockAdvanced {
        previous_unix_seconds,
        current_unix_seconds,
    }
}

/// Optional field overrides for [`build_set_payment_account_balance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetPaymentAccountBalanceParamsOverrides {
    /// Optional replacement `account_key`.
    pub account_key: Option<PaymentAccountAssetKey>,
    /// Optional replacement `minor_units`.
    pub minor_units: Option<u128>,
}

/// Builds valid [`SetPaymentAccountBalanceParams`].
#[must_use]
pub fn build_set_payment_account_balance_params(
    overrides: SetPaymentAccountBalanceParamsOverrides,
) -> SetPaymentAccountBalanceParams {
    SetPaymentAccountBalanceParams {
        account_key: overrides
            .account_key
            .unwrap_or_else(|| build_payment_account_asset_key(Default::default())),
        minor_units: overrides.minor_units.unwrap_or(DEFAULT_UPDATED_BALANCE),
    }
}

/// Empty overrides for [`build_set_payment_account_balance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetPaymentAccountBalancePayloadOverrides {}

/// Builds valid [`SetPaymentAccountBalancePayload`].
#[must_use]
pub const fn build_set_payment_account_balance_payload(
    _overrides: SetPaymentAccountBalancePayloadOverrides,
) -> SetPaymentAccountBalancePayload {
    SetPaymentAccountBalancePayload {}
}

/// Optional field overrides for [`build_payment_account_balance_updated`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentAccountBalanceUpdatedOverrides {
    /// Optional replacement `previous_balance_minor_units`.
    pub previous_balance_minor_units: Option<u128>,
    /// Optional replacement `current_balance_minor_units`.
    pub current_balance_minor_units: Option<u128>,
}

/// Builds valid [`PaymentAccountBalanceUpdated`].
#[must_use]
pub const fn build_payment_account_balance_updated(
    overrides: PaymentAccountBalanceUpdatedOverrides,
) -> PaymentAccountBalanceUpdated {
    PaymentAccountBalanceUpdated {
        previous_balance_minor_units: match overrides.previous_balance_minor_units {
            Some(v) => v,
            None => DEFAULT_UNSEEDED_BUYER_BALANCE,
        },
        current_balance_minor_units: match overrides.current_balance_minor_units {
            Some(v) => v,
            None => DEFAULT_UPDATED_BALANCE,
        },
    }
}
