//! Sole `wallet-port` family call entrypoint [`call_wallet`], secret-free `Debug` for [`WalletRegisteredMember`], and direct `tracing` span wrapper.

use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::acceptance::{
    AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload, accept_wallet_forms,
};
use crate::declaration::WalletDeclarationError;
use crate::error::{LiveWalletRefusalDetail, WalletFailedCapability, WalletRecoveryAction};
use crate::port::{WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

use super::dispatch_checks::{
    map_composition_refusal, map_isolation_declaration_error, pre_dispatch_refusal,
    verify_post_port_output,
};
use super::interface::{
    WalletCallDeps, WalletCallFuture, WalletCallParams, WalletCallPayload, WalletCallReturn,
    WalletRegisteredMember,
};
use super::telemetry::{CallTelemetryTimer, emit_error_event, encode_lower_hex};

const OPAQUE_PORT_DEBUG_LABEL: &str = "<dyn IWalletPort>";

struct InstrumentedCallFuture<'a> {
    span: tracing::Span,
    inner: WalletCallFuture<'a>,
}

impl Future for InstrumentedCallFuture<'_> {
    type Output = WalletCallReturn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let span = self.span.clone();
        span.in_scope(|| self.inner.as_mut().poll(cx))
    }
}

impl Debug for WalletRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletRegisteredMember")
            .field("declaration", &self.declaration)
            .field("port", &OPAQUE_PORT_DEBUG_LABEL)
            .finish()
    }
}

/// Sole signing-only external wallet family call entrypoint dispatching by [`crate::declaration::WalletIdentifier`] across [`WalletCallDeps`] with `IW-07` secret/single-use isolation, `BS32` namespace/scheme acceptance, direct `tracing` telemetry, and post-port output verification.
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, BS32@v2, BRANCH-UNSELECTED-MEMBER
/// // Contract: call_wallet refuses an unconfigured WalletIdentifier under the local-custody empty WalletCallDeps profile and preserves any inbound PresenceConfirmationNonce SingleUseWrapper by move.
/// // Arrange: empty WalletCallDeps, Eip1193 InspectActiveSession WalletCallParams, and a Fresh WalletCallPayload carrying a 16-byte PresenceConfirmationNonce ticket.
/// // Act: call call_wallet, poll its Send future to Ready, and recover the ticket via into_unconsumed_presence_ticket.
/// // Assert: returns Err(WalletError) with ValueRefusal, MemberDispatch, SelectConfiguredMember, UnselectedIdentifier(Eip1193), and intact ticket form descriptor.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::IntentActionKind;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::call::{WalletCallDeps, WalletCallParams, WalletCallPayload, call_wallet};
/// use wallet_port::declaration::{
///     Caip10AccountId, WalletCallBounds, WalletCallBoundsConstructorParams,
///     WalletCustodyIsolationPosture, WalletExecutionContext,
///     WalletExecutionContextConstructorParams, WalletIdentifier, WalletInput, WalletOperationKind,
///     WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
///     WalletSessionBinding, WalletSessionBindingConstructorParams, WalletSessionBindingView,
///     WalletSessionFormDescriptor, WalletSigningProtocol, WalletStagePlanParams,
///     WalletStagePlanParamsConstructorParams,
/// };
/// use wallet_port::error::{
///     WalletDisposition, WalletFailedCapability, WalletRecoveryAction, WalletRefusalDetail,
/// };
/// use wallet_port::port::WalletInvocationEnvelope;
///
/// // Arrange
/// let deps = WalletCallDeps {
///     members: BTreeMap::new(),
/// };
/// let account =
///     Caip10AccountId::try_from_caip10_text(&format!("eip155:8453:0x{}", "24".repeat(20)))?;
/// let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let params = WalletCallParams {
///     identifier: WalletIdentifier::Eip1193,
///     plan_params: WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///         operation: WalletOperationKind::InspectActiveSession,
///         target_chain_id: account.chain_id().clone(),
///         expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///         expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         expected_signing_request_form: None,
///         expected_signer_account: account.clone(),
///         allowed_target_contracts: BTreeSet::from([contract]),
///         allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
///         allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
///         pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
///         presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///         session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///         call_bounds: WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///             signing_deadline_millis: 30_000,
///             max_rpc_response_bytes: 8_192,
///             max_transient_retries: 1,
///             initial_backoff_millis: Some(250),
///             max_backoff_millis: Some(1_000),
///         })?,
///     })?,
/// };
/// let execution_context = WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest {
///             bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
///         },
///     })?,
/// })?;
/// let session_binding = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
///     form_descriptor: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     view: WalletSessionBindingView {
///         wallet_identifier: WalletIdentifier::Eip1193,
///         active_chain_id: account.chain_id().clone(),
///         active_account: account,
///         signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///         signer_scheme: SignatureSchemeId::Secp256k1,
///         signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
///     },
/// })?;
/// let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ticket_form,
///     material: SingleUseMaterial::Public(vec![0x7A_u8; 16]),
/// })?;
/// let payload = WalletCallPayload {
///     execution_context,
///     envelope: WalletInvocationEnvelope::Fresh(WalletInput {
///         operation: WalletOperationKind::InspectActiveSession,
///         session_binding,
///         signing_request: None,
///         signer_key_commitment: None,
///         pq_rotation_anchor: None,
///         presence_ticket: Some(ticket),
///         session_auth_token: None,
///     }),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(result) = call_wallet(&deps, params, payload).as_mut().poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
/// let err = match result {
///     Ok(_) => return Err("unselected member must fail".into()),
///     Err(err) => err,
/// };
///
/// // Assert
/// assert_eq!(err.disposition(), WalletDisposition::ValueRefusal);
/// assert_eq!(err.failed_capability(), WalletFailedCapability::MemberDispatch);
/// assert_eq!(err.recovery_action(), WalletRecoveryAction::SelectConfiguredMember);
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&WalletRefusalDetail::UnselectedIdentifier {
///         identifier: WalletIdentifier::Eip1193,
///     })
/// );
/// assert_eq!(
///     err.into_unconsumed_presence_ticket()
///         .map(|recovered| recovered.form_descriptor()),
///     Some(ticket_form)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_wallet<'a>(
    deps: &'a WalletCallDeps,
    params: WalletCallParams,
    payload: WalletCallPayload,
) -> WalletCallFuture<'a> {
    let exec_key = payload.execution_context.execution_idempotency_key();
    let WalletInvocationEnvelope::Fresh(input) = payload.envelope;
    let correlation_id_hex = encode_lower_hex(exec_key.correlation_id());
    let stage_identity_digest_hex = encode_lower_hex(exec_key.stage_identity_digest());
    let span = tracing::info_span!(
        "wallet_port.call_wallet",
        correlation_id = correlation_id_hex.as_str(),
        stage_identity_digest = stage_identity_digest_hex.as_str(),
        execution_scope = exec_key.execution_scope_kind().name(),
        issued_at_unix_millis = exec_key.issued_at_unix_millis(),
        operation = input.operation.name(),
        member_id = params.identifier.name(),
    );

    let inner: WalletCallFuture<'a> = Box::pin(async move {
        let timer = CallTelemetryTimer::start();
        let Some(registered) = deps.members.get(&params.identifier) else {
            return Err(pre_dispatch_refusal(
                WalletFailedCapability::MemberDispatch,
                params.identifier,
                WalletRecoveryAction::SelectConfiguredMember,
                LiveWalletRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                input.presence_ticket,
                "member_dispatch",
                timer.elapsed_micros(),
            ));
        };
        if registered.declaration.member_id() != params.identifier {
            return Err(pre_dispatch_refusal(
                WalletFailedCapability::MemberDispatch,
                params.identifier,
                WalletRecoveryAction::SelectConfiguredMember,
                LiveWalletRefusalDetail::DeclarationValidation {
                    error: Box::new(WalletDeclarationError::DeclarationScopeMemberMismatch {
                        declared_member: registered.declaration.member_id(),
                        scope_member: params.identifier,
                    }),
                },
                input.presence_ticket,
                "member_declaration_key_mismatch",
                timer.elapsed_micros(),
            ));
        }

        let input_forms = input.input_forms();
        let presence_ticket_policy = params.plan_params.presence_ticket_policy();
        if let Err(err) = input.validate_signing_only_isolation() {
            let detail = map_isolation_declaration_error(err, presence_ticket_policy, input_forms);
            return Err(pre_dispatch_refusal(
                WalletFailedCapability::ReceiptAndIsolationGate,
                params.identifier,
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                detail,
                input.presence_ticket,
                "pre_dispatch_secret_isolation",
                timer.elapsed_micros(),
            ));
        }

        let expected_output_forms = match accept_wallet_forms(
            &AcceptWalletFormsDeps,
            AcceptWalletFormsParams {
                declaration: registered.declaration.clone(),
                plan_params: params.plan_params.clone(),
                execution_scope: exec_key.scope_kind(),
            },
            AcceptWalletFormsPayload { input_forms },
        ) {
            Ok(output_forms) => output_forms,
            Err(refusal) => {
                let (recovery_action, detail) =
                    map_composition_refusal(refusal, &params.plan_params, input_forms);
                return Err(pre_dispatch_refusal(
                    WalletFailedCapability::ReceiptAndIsolationGate,
                    params.identifier,
                    recovery_action,
                    detail,
                    input.presence_ticket,
                    "pre_dispatch_acceptance",
                    timer.elapsed_micros(),
                ));
            }
        };

        let expected_presence_ticket_form = input_forms.presence_ticket_form;
        let port = Arc::clone(&registered.port);
        let output = match port
            .invoke(
                WalletPortParams {
                    plan_params: params.plan_params,
                },
                WalletPortPayload {
                    execution_context: payload.execution_context,
                    envelope: WalletInvocationEnvelope::Fresh(input),
                },
            )
            .await
        {
            Ok(output) => output,
            Err(wallet_error) => {
                emit_error_event(&wallet_error, "port_invoke", timer.elapsed_micros());
                return Err(wallet_error);
            }
        };

        verify_post_port_output(
            params.identifier,
            expected_output_forms,
            presence_ticket_policy,
            expected_presence_ticket_form,
            output,
            timer.elapsed_micros(),
        )
    });

    Box::pin(InstrumentedCallFuture { span, inner })
}
