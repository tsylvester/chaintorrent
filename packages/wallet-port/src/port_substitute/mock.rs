//! Reusable `test-support` owned-object `<Type>Overrides`, `build_*` builders, and standalone function mock [`mock_run_wallet_port_contract`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides,
    Eip155Caip2ChainIdConstructorParamsOverrides, IntentActionKind, IntentNonce,
    build_caip2_chain_id, build_eip155_caip2_chain_id, build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};

use crate::call::{
    WalletConsumerRegressionCase, WalletPortHandle, WalletProducerRegressionCase,
    WalletRegisteredMember,
};
use crate::declaration::{
    Caip10AccountId, Caip10AccountIdConstructorParamsOverrides,
    Eip155Caip10AccountIdConstructorParamsOverrides, WalletExecutionContext, WalletIdentifier,
    WalletMemberDeclaration, WalletMemberDeclarationConstructorParamsOverrides,
    WalletOperationKind, WalletSessionBinding, WalletSessionBindingConstructorParamsOverrides,
    WalletSessionBindingViewOverrides, WalletSessionFormDescriptor, WalletSigningRequest,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParamsOverrides,
    build_caip10_account_id, build_eip155_caip10_account_id, build_wallet_execution_context,
    build_wallet_member_declaration, build_wallet_session_binding,
    build_wallet_session_binding_view, build_wallet_signing_request,
    build_wallet_stage_plan_params,
};

use super::interface::{
    MIN_WALLET_PORT_CONTRACT_CASES, WalletPortContractCheck, WalletPortSubstitute,
    WalletPortSubstituteConfig, WalletSubstituteCallOutcome, WalletSubstituteRecordedCall,
    WalletSubstituteResponseMode, WalletSubstituteSnapshot, WalletSubstituteTransportError,
    WalletSubstituteTransportFaultKind,
};
use super::interface_contract::{
    WalletPortContractDeps, WalletPortContractFuture, WalletPortContractParams,
    WalletPortContractPayload, WalletPortContractSuccessReturn, WalletPortRegressionCase,
};

const DEFAULT_SUBSTITUTE_SIGNATURE_SEED: [u8; 32] = [0x42_u8; 32];
const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];
const DEFAULT_DEADLINE_MILLIS: u64 = 30_000_u64;
const MISMATCH_EVM_CHAIN_ID: u64 = 10_u64;
const MISMATCH_EVM_ADDRESS_BYTE: u8 = 0xAB_u8;

/// Optional field overrides for [`build_wallet_substitute_transport_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSubstituteTransportErrorOverrides {
    /// Optional replacement external wallet member identifier.
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement wallet operation kind.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement pre-effect transport fault classification.
    pub fault: Option<WalletSubstituteTransportFaultKind>,
    /// Optional replacement interactive signing deadline in milliseconds.
    pub deadline_millis: Option<u64>,
}

/// Builds a valid [`WalletSubstituteTransportError`].
#[must_use]
pub fn build_wallet_substitute_transport_error(
    overrides: WalletSubstituteTransportErrorOverrides,
) -> WalletSubstituteTransportError {
    WalletSubstituteTransportError {
        member_id: overrides.member_id.unwrap_or(WalletIdentifier::Eip1193),
        operation: overrides
            .operation
            .unwrap_or(WalletOperationKind::SignExplicitNonceIntent),
        fault: overrides
            .fault
            .unwrap_or(WalletSubstituteTransportFaultKind::ProviderDisconnected),
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_wallet_port_substitute_config`] and [`build_wallet_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletPortSubstituteConfigOverrides {
    /// Optional replacement static member declaration.
    pub declaration: Option<WalletMemberDeclaration>,
    /// Optional replacement live active session binding.
    pub active_session: Option<WalletSessionBinding>,
    /// Optional replacement outer-edge response mode.
    pub response_mode: Option<WalletSubstituteResponseMode>,
    /// Optional replacement non-zero `32`-byte deterministic signature seed.
    pub signature_seed: Option<[u8; 32]>,
}

/// Builds a valid [`WalletPortSubstituteConfig`], aligning unspecified `declaration` or `active_session`.
#[must_use]
pub fn build_wallet_port_substitute_config(
    overrides: WalletPortSubstituteConfigOverrides,
) -> WalletPortSubstituteConfig {
    let (declaration, active_session) = match (overrides.declaration, overrides.active_session) {
        (Some(declaration), Some(active_session)) => (declaration, active_session),
        (Some(declaration), None) => {
            let session_form = declaration
                .accepted_session_forms()
                .iter()
                .next()
                .copied()
                .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712);
            let active_account = declaration
                .access_scope()
                .allowed_accounts()
                .iter()
                .find(|acct| acct.chain_id().namespace() == session_form.caip2_namespace())
                .cloned();
            let signer_scheme = declaration
                .supported_signing_schemes()
                .iter()
                .next()
                .copied();
            let active_session = match active_account {
                Some(account) => {
                    let view =
                        build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
                            wallet_identifier: Some(declaration.member_id()),
                            active_chain_id: Some(account.chain_id().clone()),
                            active_account: Some(account),
                            signing_protocol: Some(session_form.signing_protocol()),
                            signer_scheme,
                            ..WalletSessionBindingViewOverrides::default()
                        });
                    build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                        form_descriptor: Some(session_form),
                        view: Some(view),
                    })
                }
                None => {
                    build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                        form_descriptor: Some(session_form),
                        view: None,
                    })
                }
            };
            (declaration, active_session)
        }
        (None, Some(active_session)) => {
            let member_id = active_session.form_descriptor().wallet_identifier();
            let declaration = build_wallet_member_declaration(
                WalletMemberDeclarationConstructorParamsOverrides {
                    member_id: Some(member_id),
                    ..WalletMemberDeclarationConstructorParamsOverrides::default()
                },
            );
            (declaration, active_session)
        }
        (None, None) => (
            build_wallet_member_declaration(
                WalletMemberDeclarationConstructorParamsOverrides::default(),
            ),
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default()),
        ),
    };
    WalletPortSubstituteConfig {
        declaration,
        active_session,
        response_mode: overrides
            .response_mode
            .unwrap_or(WalletSubstituteResponseMode::AdmitAndSign),
        signature_seed: overrides
            .signature_seed
            .unwrap_or(DEFAULT_SUBSTITUTE_SIGNATURE_SEED),
    }
}

/// Builds a valid stateful [`WalletPortSubstitute`] via [`WalletPortSubstitute::try_new`].
#[must_use]
pub fn build_wallet_port_substitute(
    overrides: WalletPortSubstituteConfigOverrides,
) -> WalletPortSubstitute {
    WalletPortSubstitute::try_new(build_wallet_port_substitute_config(overrides))
        .expect("built WalletPortSubstituteConfig satisfies substitute invariants")
}

/// Optional field overrides for [`build_wallet_substitute_recorded_call`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletSubstituteRecordedCallOverrides {
    /// Optional replacement `1`-based chronological invocation sequence number.
    pub call_sequence: Option<u64>,
    /// Optional replacement requested wallet operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement narrowed execution stage idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement keyed input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement target `CAIP-2` chain ID.
    pub target_chain_id: Option<Caip2ChainId>,
    /// Optional replacement expected `CAIP-10` signer account.
    pub expected_signer_account: Option<Caip10AccountId>,
    /// Optional replacement decoded explicit `IntentNonce`.
    pub intent_nonce: Option<Option<IntentNonce>>,
    /// Optional replacement decoded `IntentActionKind`.
    pub action_kind: Option<Option<IntentActionKind>>,
    /// Optional replacement decoded signer `SignatureSchemeId`.
    pub signer_scheme: Option<Option<SignatureSchemeId>>,
    /// Optional replacement inbound presence-ticket flag.
    pub had_presence_ticket: Option<bool>,
    /// Optional replacement presence-ticket commit flag.
    pub presence_ticket_committed: Option<bool>,
    /// Optional replacement secret-free call outcome.
    pub outcome: Option<WalletSubstituteCallOutcome>,
}

/// Builds a valid [`WalletSubstituteRecordedCall`].
#[must_use]
pub fn build_wallet_substitute_recorded_call(
    overrides: WalletSubstituteRecordedCallOverrides,
) -> WalletSubstituteRecordedCall {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let default_nonce = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            Some(build_intent_nonce(Default::default()))
        }
    };
    let default_action = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => Some(IntentActionKind::Lock),
    };
    let default_outcome = match operation {
        WalletOperationKind::InspectActiveSession => WalletSubstituteCallOutcome::SessionInspected,
        WalletOperationKind::SignExplicitNonceIntent => WalletSubstituteCallOutcome::IntentSigned,
    };
    WalletSubstituteRecordedCall {
        call_sequence: overrides.call_sequence.unwrap_or(1_u64),
        operation,
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        target_chain_id: overrides.target_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default())
        }),
        expected_signer_account: overrides.expected_signer_account.unwrap_or_else(|| {
            build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides::default())
        }),
        intent_nonce: overrides.intent_nonce.unwrap_or(default_nonce),
        action_kind: overrides.action_kind.unwrap_or(default_action),
        signer_scheme: overrides
            .signer_scheme
            .unwrap_or(Some(SignatureSchemeId::Secp256k1)),
        had_presence_ticket: overrides.had_presence_ticket.unwrap_or(false),
        presence_ticket_committed: overrides.presence_ticket_committed.unwrap_or(false),
        outcome: overrides.outcome.unwrap_or(default_outcome),
    }
}

/// Optional field overrides for [`build_wallet_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletSubstituteSnapshotOverrides {
    /// Optional replacement declared external wallet member identifier.
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement active session binding.
    pub active_session: Option<WalletSessionBinding>,
    /// Optional replacement outer-edge response mode.
    pub response_mode: Option<WalletSubstituteResponseMode>,
    /// Optional replacement total call count.
    pub total_calls: Option<u64>,
    /// Optional replacement inspected-session count.
    pub inspected_session_count: Option<u64>,
    /// Optional replacement signed-intent count.
    pub signed_intent_count: Option<u64>,
    /// Optional replacement rejected-prompt count.
    pub rejected_prompt_count: Option<u64>,
    /// Optional replacement chain-or-account-mismatch count.
    pub chain_or_account_mismatch_count: Option<u64>,
    /// Optional replacement pre-effect fault count.
    pub pre_effect_fault_count: Option<u64>,
    /// Optional replacement committed-presence-ticket count.
    pub committed_presence_ticket_count: Option<u64>,
    /// Optional replacement deterministic map of signed nonces per account.
    pub signed_nonces_by_account: Option<BTreeMap<Caip10AccountId, BTreeSet<IntentNonce>>>,
    /// Optional replacement chronological recorded call history.
    pub recorded_calls: Option<Vec<WalletSubstituteRecordedCall>>,
    /// Optional replacement truncation indicator.
    pub history_truncated: Option<bool>,
}

/// Builds a valid [`WalletSubstituteSnapshot`].
#[must_use]
pub fn build_wallet_substitute_snapshot(
    overrides: WalletSubstituteSnapshotOverrides,
) -> WalletSubstituteSnapshot {
    let active_session = overrides.active_session.unwrap_or_else(|| {
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default())
    });
    let member_id = overrides
        .member_id
        .unwrap_or_else(|| active_session.form_descriptor().wallet_identifier());
    WalletSubstituteSnapshot {
        member_id,
        active_session,
        response_mode: overrides
            .response_mode
            .unwrap_or(WalletSubstituteResponseMode::AdmitAndSign),
        total_calls: overrides.total_calls.unwrap_or(0_u64),
        inspected_session_count: overrides.inspected_session_count.unwrap_or(0_u64),
        signed_intent_count: overrides.signed_intent_count.unwrap_or(0_u64),
        rejected_prompt_count: overrides.rejected_prompt_count.unwrap_or(0_u64),
        chain_or_account_mismatch_count: overrides.chain_or_account_mismatch_count.unwrap_or(0_u64),
        pre_effect_fault_count: overrides.pre_effect_fault_count.unwrap_or(0_u64),
        committed_presence_ticket_count: overrides.committed_presence_ticket_count.unwrap_or(0_u64),
        signed_nonces_by_account: overrides.signed_nonces_by_account.unwrap_or_default(),
        recorded_calls: overrides.recorded_calls.unwrap_or_default(),
        history_truncated: overrides.history_truncated.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_wallet_port_contract_deps`].
#[derive(Clone, Default)]
pub struct WalletPortContractDepsOverrides {
    /// Optional replacement ready [`WalletRegisteredMember`].
    pub ready_member: Option<WalletRegisteredMember>,
    /// Optional replacement mismatched-session [`WalletPortHandle`].
    pub chain_or_account_mismatch_port: Option<WalletPortHandle>,
    /// Optional replacement user-rejection [`WalletPortHandle`].
    pub user_rejection_port: Option<WalletPortHandle>,
    /// Optional replacement pre-effect fault [`WalletPortHandle`].
    pub pre_effect_fault_port: Option<WalletPortHandle>,
}

/// Builds [`WalletPortContractDeps`] wired by default to four configured `Arc<WalletPortSubstitute>` roles (`ready`, `mismatch`, `user_rejection`, and `pre_effect_fault`) aligned with [`build_wallet_port_contract_payload`].
#[must_use]
pub fn build_wallet_port_contract_deps(
    overrides: WalletPortContractDepsOverrides,
) -> WalletPortContractDeps {
    let default_declaration = build_wallet_member_declaration(
        WalletMemberDeclarationConstructorParamsOverrides::default(),
    );
    let default_active_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default());

    let ready_member = overrides.ready_member.unwrap_or_else(|| {
        let ready_sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
            declaration: Some(default_declaration.clone()),
            active_session: Some(default_active_session.clone()),
            response_mode: Some(WalletSubstituteResponseMode::AdmitAndSign),
            signature_seed: Some(DEFAULT_SUBSTITUTE_SIGNATURE_SEED),
        });
        WalletRegisteredMember {
            declaration: default_declaration.clone(),
            port: Arc::new(ready_sub),
        }
    });

    let chain_or_account_mismatch_port =
        overrides.chain_or_account_mismatch_port.unwrap_or_else(|| {
            let mismatch_chain =
                build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                    chain_id: Some(MISMATCH_EVM_CHAIN_ID),
                });
            let mismatch_account =
                build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
                    chain_id: Some(mismatch_chain),
                    address_bytes: Some([MISMATCH_EVM_ADDRESS_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                })
                .into_caip10_account_id();
            let mismatch_session =
                build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    view: Some(build_wallet_session_binding_view(
                        WalletSessionBindingViewOverrides {
                            wallet_identifier: Some(WalletIdentifier::Eip1193),
                            active_chain_id: Some(mismatch_account.chain_id().clone()),
                            active_account: Some(mismatch_account),
                            ..WalletSessionBindingViewOverrides::default()
                        },
                    )),
                });
            let mismatch_sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
                declaration: Some(default_declaration.clone()),
                active_session: Some(mismatch_session),
                response_mode: Some(WalletSubstituteResponseMode::AdmitAndSign),
                signature_seed: Some(DEFAULT_SUBSTITUTE_SIGNATURE_SEED),
            });
            Arc::new(mismatch_sub)
        });

    let user_rejection_port = overrides.user_rejection_port.unwrap_or_else(|| {
        let reject_sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
            declaration: Some(default_declaration.clone()),
            active_session: Some(default_active_session.clone()),
            response_mode: Some(WalletSubstituteResponseMode::RejectUserPrompt),
            signature_seed: Some(DEFAULT_SUBSTITUTE_SIGNATURE_SEED),
        });
        Arc::new(reject_sub)
    });

    let pre_effect_fault_port = overrides.pre_effect_fault_port.unwrap_or_else(|| {
        let fault_sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
            declaration: Some(default_declaration),
            active_session: Some(default_active_session),
            response_mode: Some(WalletSubstituteResponseMode::TransportUnavailable),
            signature_seed: Some(DEFAULT_SUBSTITUTE_SIGNATURE_SEED),
        });
        Arc::new(fault_sub)
    });

    WalletPortContractDeps {
        ready_member,
        chain_or_account_mismatch_port,
        user_rejection_port,
        pre_effect_fault_port,
    }
}

/// Optional field overrides for [`build_wallet_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletPortContractParamsOverrides {
    /// Optional replacement target [`WalletIdentifier`].
    pub identifier: Option<WalletIdentifier>,
    /// Optional replacement bounded seeded case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`WalletPortContractParams`].
#[must_use]
pub fn build_wallet_port_contract_params(
    overrides: WalletPortContractParamsOverrides,
) -> WalletPortContractParams {
    WalletPortContractParams {
        identifier: overrides.identifier.unwrap_or(WalletIdentifier::Eip1193),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(MIN_WALLET_PORT_CONTRACT_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_wallet_port_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletPortRegressionCaseOverrides {
    /// Optional replacement closed port-contract check.
    pub check: Option<WalletPortContractCheck>,
    /// Optional replacement execution context.
    pub execution_context: Option<WalletExecutionContext>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<WalletStagePlanParams>,
    /// Optional replacement session binding.
    pub session_binding: Option<WalletSessionBinding>,
    /// Optional replacement signing request option.
    pub signing_request: Option<Option<WalletSigningRequest>>,
    /// Optional replacement signer handshake key commitment option.
    pub signer_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement post-quantum anchor commitment option.
    pub pq_rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement raw public `PresenceConfirmationNonce` bytes option.
    pub presence_ticket_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement raw `VerificationSecret` bytes option.
    pub session_auth_bytes: Option<Option<Vec<u8>>>,
}

/// Builds a valid [`WalletPortRegressionCase`].
#[must_use]
pub fn build_wallet_port_regression_case(
    overrides: WalletPortRegressionCaseOverrides,
) -> WalletPortRegressionCase {
    let check = overrides
        .check
        .unwrap_or(WalletPortContractCheck::ExplicitNonceIntentSigning);
    let default_operation = match check {
        WalletPortContractCheck::ActiveSessionInspection => {
            WalletOperationKind::InspectActiveSession
        }
        WalletPortContractCheck::ExplicitNonceIntentSigning
        | WalletPortContractCheck::SigningOnlySecretIsolation
        | WalletPortContractCheck::NamespaceAndSchemeScoping
        | WalletPortContractCheck::AccessScopeAndReceiptGate
        | WalletPortContractCheck::ChainOrAccountMismatch
        | WalletPortContractCheck::UserPromptRejection
        | WalletPortContractCheck::PreEffectFaultTicketRecovery => {
            WalletOperationKind::SignExplicitNonceIntent
        }
    };
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(default_operation),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        })
    });
    let default_signing_request = match plan_params.operation() {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            Some(build_wallet_signing_request(Default::default()))
        }
    };
    WalletPortRegressionCase {
        check,
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_wallet_execution_context(Default::default())),
        plan_params,
        session_binding: overrides.session_binding.unwrap_or_else(|| {
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default())
        }),
        signing_request: overrides.signing_request.unwrap_or(default_signing_request),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or(None),
        pq_rotation_anchor: overrides.pq_rotation_anchor.unwrap_or(None),
        presence_ticket_bytes: overrides
            .presence_ticket_bytes
            .unwrap_or_else(|| Some(vec![0x7A_u8; 16])),
        session_auth_bytes: overrides.session_auth_bytes.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletPortContractPayloadOverrides {
    /// Optional replacement live active session binding (defaults to `build_wallet_session_binding(Default::default())`).
    pub active_session: Option<WalletSessionBinding>,
    /// Optional replacement persisted producer regression cases.
    pub producer_regression_cases: Option<Vec<WalletProducerRegressionCase>>,
    /// Optional replacement persisted consumer regression cases.
    pub consumer_regression_cases: Option<Vec<WalletConsumerRegressionCase>>,
    /// Optional replacement persisted direct port regression cases.
    pub port_regression_cases: Option<Vec<WalletPortRegressionCase>>,
}

/// Builds a valid [`WalletPortContractPayload`] aligned out of the box with [`build_wallet_port_contract_deps`].
#[must_use]
pub fn build_wallet_port_contract_payload(
    overrides: WalletPortContractPayloadOverrides,
) -> WalletPortContractPayload {
    WalletPortContractPayload {
        active_session: overrides.active_session.unwrap_or_else(|| {
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default())
        }),
        producer_regression_cases: overrides.producer_regression_cases.unwrap_or_default(),
        consumer_regression_cases: overrides.consumer_regression_cases.unwrap_or_default(),
        port_regression_cases: overrides.port_regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_wallet_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletPortContractSuccessReturnOverrides {
    /// Optional replacement count of closed port-contract checks passed.
    pub checks_passed: Option<u32>,
    /// Optional replacement direct port-contract cases verified.
    pub cases_verified: Option<u32>,
    /// Optional replacement delegated producer cases verified.
    pub producer_cases_verified: Option<u32>,
    /// Optional replacement delegated consumer cases verified.
    pub consumer_cases_verified: Option<u32>,
}

/// Builds a valid [`WalletPortContractSuccessReturn`].
#[must_use]
pub fn build_wallet_port_contract_success_return(
    overrides: WalletPortContractSuccessReturnOverrides,
) -> WalletPortContractSuccessReturn {
    WalletPortContractSuccessReturn {
        checks_passed: overrides.checks_passed.unwrap_or(8_u32),
        cases_verified: overrides.cases_verified.unwrap_or(8_u32),
        producer_cases_verified: overrides.producer_cases_verified.unwrap_or(2_u32),
        consumer_cases_verified: overrides.consumer_cases_verified.unwrap_or(4_u32),
    }
}

/// Standalone function mock compatible with [`super::WalletPortContractFn`] returning [`build_wallet_port_contract_success_return`] directly.
pub fn mock_run_wallet_port_contract<'a>(
    _deps: &'a WalletPortContractDeps,
    _params: WalletPortContractParams,
    _payload: WalletPortContractPayload,
) -> WalletPortContractFuture<'a> {
    Box::pin(async move {
        Ok(build_wallet_port_contract_success_return(
            WalletPortContractSuccessReturnOverrides::default(),
        ))
    })
}
