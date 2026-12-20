//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for `CAIP-10` account bindings, call bounds, execution context, and input-fingerprint parameters.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProductKeyedDigestParamsOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_evm_bytes20_principal_view, build_principal_id, build_product_keyed_digest_params,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainId,
    Eip155Caip2ChainIdConstructorParamsOverrides, build_caip2_chain_id,
    build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};

use super::interface::MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES;
use super::interface_account_scope::{
    Caip10AccountId, Caip10AccountIdConstructorParams, ChainPqCaip10AccountId,
    ChainPqCaip10AccountIdConstructorParams, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams, ValidatedWalletExecutionContextParams,
    VerifiedChainPqCallBounds, VerifiedChainPqCallBoundsConstructorParams, WalletCallBounds,
    WalletCallBoundsConstructorParams, WalletExecutionContext,
    WalletExecutionContextConstructorParams,
};
use super::interface_products::WalletInputFingerprintParams;

pub use super::mock_scope::{
    ValidatedWalletAccessScopeParamsOverrides,
    VerifiedChainPqContractSetConstructorParamsOverrides,
    VerifiedDualChainContractSetConstructorParamsOverrides,
    VerifiedEip155AccountSetConstructorParamsOverrides,
    VerifiedEvmContractSetConstructorParamsOverrides,
    VerifiedWalletConnectScopeConstructorParamsOverrides,
    WalletAccessScopeConstructorParamsOverrides, build_validated_wallet_access_scope_params,
    build_verified_chain_pq_contract_set, build_verified_chain_pq_contract_set_constructor_params,
    build_verified_dual_chain_contract_set,
    build_verified_dual_chain_contract_set_constructor_params, build_verified_eip155_account_set,
    build_verified_eip155_account_set_constructor_params, build_verified_evm_contract_set,
    build_verified_evm_contract_set_constructor_params, build_verified_wallet_connect_scope,
    build_verified_wallet_connect_scope_constructor_params, build_wallet_access_scope,
    build_wallet_access_scope_constructor_params,
};

pub(super) const DEFAULT_EVM_ACCOUNT_BYTE: u8 = 0x24;
pub(super) const DEFAULT_CHAIN_PQ_ACCOUNT_BYTE: u8 = 0x42;
pub(super) const DEFAULT_EVM_CONTRACT_BYTE: u8 = 0x19;
pub(super) const DEFAULT_CHAIN_PQ_CONTRACT_BYTE: u8 = 0x91;
pub(super) const DEFAULT_SIGNING_DEADLINE_MILLIS: u64 = 30_000;
pub(super) const DEFAULT_RPC_RESPONSE_CEILING_BYTES: u32 = 16_384;
pub(super) const DEFAULT_TRANSIENT_RETRIES: u8 = 2;
pub(super) const DEFAULT_INITIAL_BACKOFF_MILLIS: u64 = 250;
pub(super) const DEFAULT_MAX_BACKOFF_MILLIS: u64 = 2_000;

/// Optional field overrides for [`build_caip10_account_id_constructor_params`] and [`build_caip10_account_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Caip10AccountIdConstructorParamsOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement `PrincipalId`.
    pub principal: Option<PrincipalId>,
}

/// Builds valid [`Caip10AccountIdConstructorParams`], aligning unspecified `chain_id` or `principal` when only one is overridden.
pub fn build_caip10_account_id_constructor_params(
    overrides: Caip10AccountIdConstructorParamsOverrides,
) -> Caip10AccountIdConstructorParams {
    match (overrides.chain_id, overrides.principal) {
        (Some(chain_id), Some(principal)) => Caip10AccountIdConstructorParams {
            chain_id,
            principal,
        },
        (Some(chain_id), None) => {
            let principal = match chain_id.namespace() {
                Caip2ChainNamespace::Eip155 => {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        view: Some(PrincipalIdView::EvmBytes20(
                            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                                bytes: Some([DEFAULT_EVM_ACCOUNT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                            }),
                        )),
                    })
                }
                Caip2ChainNamespace::ChainPq => {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        view: Some(PrincipalIdView::ProtocolBytes64(
                            build_protocol_bytes64_principal_view(
                                ProtocolBytes64PrincipalViewOverrides {
                                    bytes: Some(
                                        [DEFAULT_CHAIN_PQ_ACCOUNT_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                },
                            ),
                        )),
                    })
                }
            };
            Caip10AccountIdConstructorParams {
                chain_id,
                principal,
            }
        }
        (None, Some(principal)) => {
            let chain_id = match principal.form_descriptor() {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: None,
                    })
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::ChainPq),
                        chain_id: Some(512_001),
                    })
                }
            };
            Caip10AccountIdConstructorParams {
                chain_id,
                principal,
            }
        }
        (None, None) => Caip10AccountIdConstructorParams {
            chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default()),
            principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([DEFAULT_EVM_ACCOUNT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            }),
        },
    }
}

/// Builds a valid real [`Caip10AccountId`] via [`Caip10AccountId::try_new`].
pub fn build_caip10_account_id(
    overrides: Caip10AccountIdConstructorParamsOverrides,
) -> Caip10AccountId {
    Caip10AccountId::try_new(build_caip10_account_id_constructor_params(overrides))
        .expect("built Caip10AccountIdConstructorParams satisfy CAIP-10 invariants")
}

/// Optional field overrides for [`build_eip155_caip10_account_id_constructor_params`] and [`build_eip155_caip10_account_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Eip155Caip10AccountIdConstructorParamsOverrides {
    /// Optional replacement `Base` `eip155:<chain_id>`.
    pub chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement `20`-byte EVM account address.
    pub address_bytes: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
}

/// Builds valid [`Eip155Caip10AccountIdConstructorParams`].
pub fn build_eip155_caip10_account_id_constructor_params(
    overrides: Eip155Caip10AccountIdConstructorParamsOverrides,
) -> Eip155Caip10AccountIdConstructorParams {
    Eip155Caip10AccountIdConstructorParams {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
        }),
        address_bytes: overrides
            .address_bytes
            .unwrap_or([DEFAULT_EVM_ACCOUNT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
    }
}

/// Builds a valid real [`Eip155Caip10AccountId`] via [`Eip155Caip10AccountId::try_new`].
pub fn build_eip155_caip10_account_id(
    overrides: Eip155Caip10AccountIdConstructorParamsOverrides,
) -> Eip155Caip10AccountId {
    Eip155Caip10AccountId::try_new(build_eip155_caip10_account_id_constructor_params(overrides))
        .expect("built Eip155Caip10AccountIdConstructorParams satisfy non-zero EVM invariants")
}

/// Optional field overrides for [`build_chain_pq_caip10_account_id_constructor_params`] and [`build_chain_pq_caip10_account_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqCaip10AccountIdConstructorParamsOverrides {
    /// Optional replacement `Chain_PQ` `chainpq:<chain_id>`.
    pub chain_id: Option<ChainPqCaip2ChainId>,
    /// Optional replacement `64`-byte `Chain_PQ` account principal.
    pub address_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid [`ChainPqCaip10AccountIdConstructorParams`].
pub fn build_chain_pq_caip10_account_id_constructor_params(
    overrides: ChainPqCaip10AccountIdConstructorParamsOverrides,
) -> ChainPqCaip10AccountIdConstructorParams {
    ChainPqCaip10AccountIdConstructorParams {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
        }),
        address_bytes: overrides
            .address_bytes
            .unwrap_or([DEFAULT_CHAIN_PQ_ACCOUNT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Builds a valid real [`ChainPqCaip10AccountId`] via [`ChainPqCaip10AccountId::try_new`].
pub fn build_chain_pq_caip10_account_id(
    overrides: ChainPqCaip10AccountIdConstructorParamsOverrides,
) -> ChainPqCaip10AccountId {
    ChainPqCaip10AccountId::try_new(build_chain_pq_caip10_account_id_constructor_params(
        overrides,
    ))
    .expect("built ChainPqCaip10AccountIdConstructorParams satisfy non-zero Chain_PQ invariants")
}

/// Optional field overrides for [`build_wallet_call_bounds_constructor_params`] and [`build_wallet_call_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletCallBoundsConstructorParamsOverrides {
    /// Optional replacement signing deadline in milliseconds.
    pub signing_deadline_millis: Option<u64>,
    /// Optional replacement pre-parse RPC response ceiling in bytes.
    pub max_rpc_response_bytes: Option<u32>,
    /// Optional replacement maximum transient retry count.
    pub max_transient_retries: Option<u8>,
    /// Optional replacement initial retry backoff option.
    pub initial_backoff_millis: Option<Option<u64>>,
    /// Optional replacement maximum retry backoff option.
    pub max_backoff_millis: Option<Option<u64>>,
}

/// Builds valid [`WalletCallBoundsConstructorParams`], aligning backoff fields when `max_transient_retries == 0`.
pub fn build_wallet_call_bounds_constructor_params(
    overrides: WalletCallBoundsConstructorParamsOverrides,
) -> WalletCallBoundsConstructorParams {
    let max_transient_retries = overrides
        .max_transient_retries
        .unwrap_or(DEFAULT_TRANSIENT_RETRIES);
    let default_initial = if max_transient_retries == 0 {
        None
    } else {
        Some(DEFAULT_INITIAL_BACKOFF_MILLIS)
    };
    let default_max = if max_transient_retries == 0 {
        None
    } else {
        Some(DEFAULT_MAX_BACKOFF_MILLIS)
    };
    WalletCallBoundsConstructorParams {
        signing_deadline_millis: overrides
            .signing_deadline_millis
            .unwrap_or(DEFAULT_SIGNING_DEADLINE_MILLIS),
        max_rpc_response_bytes: overrides
            .max_rpc_response_bytes
            .unwrap_or(DEFAULT_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries,
        initial_backoff_millis: overrides.initial_backoff_millis.unwrap_or(default_initial),
        max_backoff_millis: overrides.max_backoff_millis.unwrap_or(default_max),
    }
}

/// Builds a valid real [`WalletCallBounds`] via [`WalletCallBounds::try_new`].
pub fn build_wallet_call_bounds(
    overrides: WalletCallBoundsConstructorParamsOverrides,
) -> WalletCallBounds {
    WalletCallBounds::try_new(build_wallet_call_bounds_constructor_params(overrides))
        .expect("built WalletCallBoundsConstructorParams satisfy WalletCallBounds invariants")
}

/// Optional field overrides for [`build_verified_chain_pq_call_bounds_constructor_params`] and [`build_verified_chain_pq_call_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqCallBoundsConstructorParamsOverrides {
    /// Optional replacement `WalletCallBounds`.
    pub call_bounds: Option<WalletCallBounds>,
}

/// Builds valid [`VerifiedChainPqCallBoundsConstructorParams`].
pub fn build_verified_chain_pq_call_bounds_constructor_params(
    overrides: VerifiedChainPqCallBoundsConstructorParamsOverrides,
) -> VerifiedChainPqCallBoundsConstructorParams {
    VerifiedChainPqCallBoundsConstructorParams {
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
                max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
                ..WalletCallBoundsConstructorParamsOverrides::default()
            })
        }),
    }
}

/// Builds a valid real [`VerifiedChainPqCallBounds`] via [`VerifiedChainPqCallBounds::try_new`].
pub fn build_verified_chain_pq_call_bounds(
    overrides: VerifiedChainPqCallBoundsConstructorParamsOverrides,
) -> VerifiedChainPqCallBounds {
    VerifiedChainPqCallBounds::try_new(build_verified_chain_pq_call_bounds_constructor_params(
        overrides,
    ))
    .expect("built VerifiedChainPqCallBounds satisfy Chain_PQ response floor")
}

/// Optional field overrides for [`build_wallet_execution_context_constructor_params`] and [`build_wallet_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletExecutionContextConstructorParamsOverrides {
    /// Optional replacement `StageIdempotencyKey`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `InputFingerprint`.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`WalletExecutionContextConstructorParams`].
pub fn build_wallet_execution_context_constructor_params(
    overrides: WalletExecutionContextConstructorParamsOverrides,
) -> WalletExecutionContextConstructorParams {
    WalletExecutionContextConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid real [`WalletExecutionContext`] via [`WalletExecutionContext::try_new`].
pub fn build_wallet_execution_context(
    overrides: WalletExecutionContextConstructorParamsOverrides,
) -> WalletExecutionContext {
    WalletExecutionContext::try_new(build_wallet_execution_context_constructor_params(overrides))
        .expect("built WalletExecutionContextConstructorParams carry non-SagaRun execution key")
}

/// Optional field overrides for [`build_validated_wallet_execution_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedWalletExecutionContextParamsOverrides {
    /// Optional replacement narrowed `ExecutionStageIdempotencyKey`.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `InputFingerprint`.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ValidatedWalletExecutionContextParams`].
pub fn build_validated_wallet_execution_context_params(
    overrides: ValidatedWalletExecutionContextParamsOverrides,
) -> ValidatedWalletExecutionContextParams {
    ValidatedWalletExecutionContextParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Unit overrides struct for [`build_wallet_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletInputFingerprintParamsOverrides;

/// Builds [`WalletInputFingerprintParams`] from handed borrows `secret`, `digest_key`, and `context`, delegating to [`build_product_keyed_digest_params`].
pub fn build_wallet_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: WalletInputFingerprintParamsOverrides,
) -> WalletInputFingerprintParams<'a> {
    let digest_params = build_product_keyed_digest_params(
        secret,
        digest_key,
        context,
        ProductKeyedDigestParamsOverrides,
    );
    WalletInputFingerprintParams {
        secret: digest_params.secret,
        digest_key: digest_params.digest_key,
        context: digest_params.context,
    }
}
