//! Secret-free `tracing` telemetry timer, exhaustive canonical `refusal_detail` formatter, and structured outcome event helpers for [`super::dispatch::call_wallet`].

use std::fmt::{self, Display, Formatter, Write as _};

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{WalletDeclarationError, WalletIdentifier, WalletOutput};
use crate::error::{
    WalletAccessScopeRefusal, WalletCompositionContractRefusal, WalletError, WalletRefusalDetail,
    WalletRefusedSlot, WalletSecretIsolationRefusal,
};

pub(super) struct CallTelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallTelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

const fn declaration_error_tag(error: &WalletDeclarationError) -> &'static str {
    match error {
        WalletDeclarationError::SecretWrapper(_) => "secret_wrapper",
        WalletDeclarationError::SingleUseWrapper(_) => "single_use_wrapper",
        WalletDeclarationError::IdempotencyPrimitive(_) => "idempotency_primitive",
        WalletDeclarationError::DeploymentIdentity(_) => "deployment_identity",
        WalletDeclarationError::KeyCommitment(_) => "key_commitment",
        WalletDeclarationError::IntentAndVoucherForms(_) => "intent_and_voucher_forms",
        WalletDeclarationError::EmptyProductEncoding => "empty_product_encoding",
        WalletDeclarationError::ProductEncodingExceedsMaximum { .. } => {
            "product_encoding_exceeds_maximum"
        }
        WalletDeclarationError::TruncatedEncodingFrame { .. } => "truncated_encoding_frame",
        WalletDeclarationError::InvalidFixedEncodingLength { .. } => {
            "invalid_fixed_encoding_length"
        }
        WalletDeclarationError::TrailingEncodingBytes { .. } => "trailing_encoding_bytes",
        WalletDeclarationError::EncodingLengthOverflow => "encoding_length_overflow",
        WalletDeclarationError::UnsupportedEncodingVersion { .. } => "unsupported_encoding_version",
        WalletDeclarationError::NonCanonicalReencoding => "non_canonical_reencoding",
        WalletDeclarationError::UnknownIdentifierName { .. } => "unknown_identifier_name",
        WalletDeclarationError::UnknownWireCode { .. } => "unknown_wire_code",
        WalletDeclarationError::DigestContextExceedsMaximum { .. } => {
            "digest_context_exceeds_maximum"
        }
        WalletDeclarationError::DigestTranscriptLengthOverflow { .. } => {
            "digest_transcript_length_overflow"
        }
        WalletDeclarationError::CustodySecretForbiddenInExternalWallet { .. } => {
            "custody_secret_forbidden_in_external_wallet"
        }
        WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet { .. } => {
            "cryptographic_runtime_secret_forbidden_in_external_wallet"
        }
        WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet => {
            "secret_single_use_ticket_forbidden_in_external_wallet"
        }
        WalletDeclarationError::InvalidPresenceTicketForm { .. } => "invalid_presence_ticket_form",
        WalletDeclarationError::UnexpectedTransportAuthSecret => "unexpected_transport_auth_secret",
        WalletDeclarationError::SagaRunScopeKeyRefused => "saga_run_scope_key_refused",
        WalletDeclarationError::Caip10LengthOutOfBounds { .. } => "caip10_length_out_of_bounds",
        WalletDeclarationError::InvalidCaip10AccountSyntax { .. } => {
            "invalid_caip10_account_syntax"
        }
        WalletDeclarationError::Caip10PrincipalNamespaceMismatch { .. } => {
            "caip10_principal_namespace_mismatch"
        }
        WalletDeclarationError::NamespaceUnsupportedByWalletMember { .. } => {
            "namespace_unsupported_by_wallet_member"
        }
        WalletDeclarationError::SessionProtocolMismatch { .. } => "session_protocol_mismatch",
        WalletDeclarationError::SessionFormMismatch { .. } => "session_form_mismatch",
        WalletDeclarationError::SigningRequestFormMismatch { .. } => {
            "signing_request_form_mismatch"
        }
        WalletDeclarationError::SessionWalletMemberMismatch { .. } => {
            "session_wallet_member_mismatch"
        }
        WalletDeclarationError::AccountChainIdMismatch { .. } => "account_chain_id_mismatch",
        WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction { .. } => {
            "disallowed_signer_scheme_for_protocol_or_action"
        }
        WalletDeclarationError::ZeroTargetContract => "zero_target_contract",
        WalletDeclarationError::ZeroActingIdentity => "zero_acting_identity",
        WalletDeclarationError::ZeroIntentExpiry => "zero_intent_expiry",
        WalletDeclarationError::ZeroEip712DomainSeparator => "zero_eip712_domain_separator",
        WalletDeclarationError::ZeroEip712StructHash => "zero_eip712_struct_hash",
        WalletDeclarationError::ZeroUnsignedIntentDigest => "zero_unsigned_intent_digest",
        WalletDeclarationError::ZeroSignerKeyCommitment => "zero_signer_key_commitment",
        WalletDeclarationError::CallPayloadLengthOutOfBounds { .. } => {
            "call_payload_length_out_of_bounds"
        }
        WalletDeclarationError::SigningDeadlineOutOfBounds { .. } => {
            "signing_deadline_out_of_bounds"
        }
        WalletDeclarationError::RpcResponseCeilingOutOfBounds { .. } => {
            "rpc_response_ceiling_out_of_bounds"
        }
        WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor { .. } => {
            "chain_pq_rpc_response_ceiling_below_floor"
        }
        WalletDeclarationError::EmptyWalletRpcResponse => "empty_wallet_rpc_response",
        WalletDeclarationError::WalletRpcResponseExceedsCeiling { .. } => {
            "wallet_rpc_response_exceeds_ceiling"
        }
        WalletDeclarationError::TransientRetryAttemptsExceedMaximum { .. } => {
            "transient_retry_attempts_exceed_maximum"
        }
        WalletDeclarationError::UnexpectedBackoffWithoutRetries => {
            "unexpected_backoff_without_retries"
        }
        WalletDeclarationError::MissingBackoffForRetries => "missing_backoff_for_retries",
        WalletDeclarationError::RetryBackoffOutOfBounds { .. } => "retry_backoff_out_of_bounds",
        WalletDeclarationError::ScopeCollectionExceedsMaximum { .. } => {
            "scope_collection_exceeds_maximum"
        }
        WalletDeclarationError::ScopeAccountOutsideAllowedChains { .. } => {
            "scope_account_outside_allowed_chains"
        }
        WalletDeclarationError::ScopeContractPrincipalFormUnsupported { .. } => {
            "scope_contract_principal_form_unsupported"
        }
        WalletDeclarationError::EmptyRequiredDeclarationSet { .. } => {
            "empty_required_declaration_set"
        }
        WalletDeclarationError::PlanOperationRequestFormInconsistent { .. } => {
            "plan_operation_request_form_inconsistent"
        }
        WalletDeclarationError::PlanPqAnchorPolicyInsufficient { .. } => {
            "plan_pq_anchor_policy_insufficient"
        }
        WalletDeclarationError::DeclarationScopeMemberMismatch { .. } => {
            "declaration_scope_member_mismatch"
        }
        WalletDeclarationError::DeclarationSessionFormBelongsToDifferentMember { .. } => {
            "declaration_session_form_belongs_to_different_member"
        }
        WalletDeclarationError::DeclarationRequestFormsMismatchSessionForms => {
            "declaration_request_forms_mismatch_session_forms"
        }
        WalletDeclarationError::DeclarationEmittedFormsMismatchRequestForms => {
            "declaration_emitted_forms_mismatch_request_forms"
        }
        WalletDeclarationError::DeclarationMissingMlDsa87ForPqOrRotation => {
            "declaration_missing_ml_dsa_87_for_pq_or_rotation"
        }
        WalletDeclarationError::DeclarationMissingRequiredPqAnchorForms => {
            "declaration_missing_required_pq_anchor_forms"
        }
    }
}

fn fmt_composition_contract_summary(
    violation: &WalletCompositionContractRefusal,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    match violation {
        WalletCompositionContractRefusal::UnsupportedExecutionScope { actual_scope } => write!(
            f,
            "composition_contract(unsupported_execution_scope:actual_scope={})",
            actual_scope.name()
        ),
        WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling { .. } => {
            f.write_str("composition_contract(call_bounds_exceed_member_ceiling)")
        }
        WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
            operation,
            missing_relation,
        } => write!(
            f,
            "composition_contract(missing_required_cross_slot_relation:operation={},missing_relation={})",
            operation.name(),
            missing_relation.name()
        ),
        WalletCompositionContractRefusal::MissingOutputInheritanceRule {
            operation,
            missing_rule,
        } => write!(
            f,
            "composition_contract(missing_output_inheritance_rule:operation={},output_slot={},inherited_property={},source_input_slot={})",
            operation.name(),
            missing_rule.output_slot.name(),
            missing_rule.inherited_property.name(),
            missing_rule.source_input_slot.name()
        ),
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName { .. } => {
            f.write_str("composition_contract(unknown_acceptance_refusal_kind_name)")
        }
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode { wire_code } => {
            write!(
                f,
                "composition_contract(unknown_acceptance_refusal_kind_wire_code:wire_code={wire_code})"
            )
        }
    }
}

pub(super) struct RefusalDetailSummary<'a>(pub(super) Option<&'a WalletRefusalDetail>);

impl Display for RefusalDetailSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Some(detail) = self.0 else {
            return f.write_str("opaque_member_source");
        };
        match detail {
            WalletRefusalDetail::ReceiptFormRefusal { refused_slot } => match refused_slot {
                WalletRefusedSlot::Operation { received } => {
                    write!(f, "receipt_form_refusal(operation={})", received.name())
                }
                WalletRefusedSlot::Input { slot } => {
                    write!(f, "receipt_form_refusal(input_slot={})", slot.name())
                }
                WalletRefusedSlot::Output { slot } => {
                    write!(f, "receipt_form_refusal(output_slot={})", slot.name())
                }
            },
            WalletRefusalDetail::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            WalletRefusalDetail::LiveLeaseConflict => f.write_str("live_lease_conflict"),
            WalletRefusalDetail::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
            WalletRefusalDetail::AlreadyClaimedSingleUseOutput => {
                f.write_str("already_claimed_single_use_output")
            }
            WalletRefusalDetail::SecretIsolation { violation } => match violation {
                WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind,
                    custody_class,
                } => write!(
                    f,
                    "secret_isolation(forbidden_secret_material:material_kind={},custody_class={})",
                    material_kind.name(),
                    custody_class.name()
                ),
                WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy,
                    actual_form,
                } => match actual_form {
                    Some(form) => write!(
                        f,
                        "secret_isolation(invalid_presence_ticket:policy={},actual_form={form})",
                        policy.name()
                    ),
                    None => write!(
                        f,
                        "secret_isolation(invalid_presence_ticket:policy={},actual_form=none)",
                        policy.name()
                    ),
                },
                WalletSecretIsolationRefusal::UnexpectedTransportAuthToken { actual_form } => {
                    write!(
                        f,
                        "secret_isolation(unexpected_transport_auth_token:actual_form={actual_form})"
                    )
                }
            },
            WalletRefusalDetail::DeclarationValidation { error } => {
                write!(
                    f,
                    "declaration_validation({})",
                    declaration_error_tag(error)
                )
            }
            WalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            } => write!(
                f,
                "namespace_or_protocol(member={},namespace={},protocol={})",
                wallet_identifier.name(),
                namespace.name(),
                protocol.name()
            ),
            WalletRefusalDetail::ChainOrAccountMismatch {
                expected_chain_id,
                actual_chain_id,
                ..
            } => write!(
                f,
                "chain_or_account_mismatch(expected_chain={expected_chain_id},actual_chain={actual_chain_id})"
            ),
            WalletRefusalDetail::AccessScope { violation } => match violation {
                WalletAccessScopeRefusal::Chain { chain_id } => {
                    write!(f, "access_scope(chain={chain_id})")
                }
                WalletAccessScopeRefusal::Account { account } => {
                    write!(f, "access_scope(account_chain={})", account.chain_id())
                }
                WalletAccessScopeRefusal::TargetContract {
                    target_contract,
                    expected_principal_form,
                } => write!(
                    f,
                    "access_scope(target_contract_form={},expected_principal_form={})",
                    target_contract.form_descriptor().name(),
                    expected_principal_form.name()
                ),
                WalletAccessScopeRefusal::Action { action_kind } => {
                    write!(f, "access_scope(action={})", action_kind.name())
                }
            },
            WalletRefusalDetail::SignerAuthority {
                action_kind,
                actual_scheme,
                pq_anchor_form,
                signer_commitment_form,
            } => write!(
                f,
                "signer_authority(action={},actual_scheme={},pq_anchor_form={},signer_commitment_form={})",
                action_kind.name(),
                actual_scheme.name(),
                pq_anchor_form.map_or("none", PqKeyCommitmentFormDescriptor::name),
                signer_commitment_form.map_or("none", HandshakeKeyCommitmentFormDescriptor::name)
            ),
            WalletRefusalDetail::UserPromptRejected {
                operation,
                target_chain_id,
                intent_nonce,
                ..
            } => write!(
                f,
                "user_prompt_rejected(operation={},chain={target_chain_id},has_nonce={})",
                operation.name(),
                intent_nonce.is_some()
            ),
            WalletRefusalDetail::EmittedSignedIntentForm {
                expected_form,
                actual_form,
            } => write!(
                f,
                "emitted_signed_intent_form(expected_form={},actual_form={})",
                expected_form.name(),
                actual_form.map_or("none", SignedIntentFormDescriptor::name)
            ),
            WalletRefusalDetail::CompositionContract { violation } => {
                fmt_composition_contract_summary(violation, f)
            }
            WalletRefusalDetail::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={},fact={})",
                outcome.record_version().name(),
                outcome.observation().fact_kind().name()
            ),
        }
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn emit_error_event(error: &WalletError, stage: &'static str, duration_micros: u64) {
    let refusal_detail = RefusalDetailSummary(error.refusal_detail()).to_string();
    tracing::warn!(
        outcome = "refused",
        stage = stage,
        duration_micros = duration_micros,
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        member_id = error.member_id().map_or("none", WalletIdentifier::name),
        refusal_detail = refusal_detail.as_str(),
        has_member_source = error.has_member_source(),
        has_unconsumed_presence_ticket = error.unconsumed_presence_ticket().is_some(),
        "wallet_call_error"
    );
}

pub(super) fn emit_success_event(
    output: &WalletOutput,
    member_id: WalletIdentifier,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "succeeded",
        duration_micros = duration_micros,
        member_id = member_id.name(),
        operation = output.operation.name(),
        verified_session_form = output.verified_session.form_descriptor().name(),
        emitted_signed_intent_form = output
            .signed_intent
            .as_ref()
            .map_or("none", |intent| intent.form_descriptor().name()),
        presence_committed = output.presence_commit_receipt.is_some(),
        "wallet_call_succeeded"
    );
}
