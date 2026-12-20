//! Interactive `XA-02` presence confirmation, single-use commit, presence receipt synthesis, and outbound frame synthesis for [`super::test_harness::ConformingTestPort`].

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseCommitReceipt, SingleUseFormDescriptor,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptConstructorParamsOverrides, IpcPresenceReceiptFormDescriptor,
    IpcPresenceReceiptProduct, IpcPresenceReceiptView, arb_malformed_ipc_frame_envelope_product,
    arb_malformed_ipc_presence_receipt_product, build_ipc_presence_receipt_product,
};
use crate::error::{IpcError, IpcLiveRefusalDetail};
use crate::port::{
    IpcConfirmedPresenceOutput, IpcOutput, IpcPortParams, IpcPresenceConfirmationOutcome,
};

use super::interface::IpcCallReturn;
use super::test_harness::{ConformingTestPort, HarnessFault};
use super::test_harness_validation::ValidatedInvocationContext;

struct ConfirmPresenceParams<'a> {
    port_params: &'a IpcPortParams,
    frame_view: &'a IpcFrameEnvelopeView,
    observed_at_unix_millis: u64,
    caller_opt: &'a mut Option<crate::declaration::IpcControlPrincipalProduct>,
    nonce_opt: &'a mut Option<crate::declaration::SingleUsePresenceNonce>,
    nonce_meta: Option<super::test_harness_validation::VerifiedNonceContext>,
    accepted_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
}

impl ConformingTestPort {
    pub(super) fn confirm_presence_and_synthesize_output(
        &self,
        params: &IpcPortParams,
        validated: ValidatedInvocationContext,
    ) -> IpcCallReturn {
        let ValidatedInvocationContext {
            observed_at_unix_millis,
            mut caller_opt,
            mut nonce_opt,
            inbound_form,
            frame_view,
            nonce_meta,
            accepted_receipt_form,
            accepted_forms,
        } = validated;

        let presence_outcome = self.confirm_presence(ConfirmPresenceParams {
            port_params: params,
            frame_view: &frame_view,
            observed_at_unix_millis,
            caller_opt: &mut caller_opt,
            nonce_opt: &mut nonce_opt,
            nonce_meta,
            accepted_receipt_form,
        })?;

        let expected_outbound_form = accepted_forms
            .map(|forms| forms.emitted_outbound_frame_form)
            .or_else(|| params.emitted_outbound_frame_forms.iter().next().copied())
            .unwrap_or(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: params.plan_params.frame_bound(),
                authority_tier: inbound_form.authority_tier(),
                requires_idempotency_key: inbound_form.requires_idempotency_key(),
            });

        let outbound_form = if self.fault == HarnessFault::WrongOutboundForm {
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                    max_inbound_frame_bytes: 256,
                    max_outbound_frame_bytes: 256,
                    max_inbound_queue_depth: 1,
                },
                authority_tier: expected_outbound_form.authority_tier(),
                requires_idempotency_key: expected_outbound_form.requires_idempotency_key(),
            }
        } else {
            expected_outbound_form
        };

        let outbound_operation = if self.fault == HarnessFault::WrongOutboundOperation {
            IpcOperationIdentifier::ALL
                .into_iter()
                .find(|&op| {
                    op != frame_view.operation
                        && op.is_mutating() == frame_view.operation.is_mutating()
                        && op.requires_local_presence()
                            == frame_view.operation.requires_local_presence()
                        && outbound_form
                            .authority_tier()
                            .satisfies_required_tier(op.required_authority_tier())
                })
                .unwrap_or(frame_view.operation)
        } else {
            frame_view.operation
        };

        let outbound_frame = if self.fault == HarnessFault::CorruptOutboundFrame {
            let mut runner = TestRunner::new_with_rng(
                Config::default(),
                TestRng::from_seed(RngAlgorithm::ChaCha, &[0x24_u8; 32]),
            );
            let strat = arb_malformed_ipc_frame_envelope_product(outbound_form);
            match strat.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::LiveLeaseConflict,
                        None,
                        None,
                    ));
                }
            }
        } else {
            match IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                form_descriptor: outbound_form,
                view: IpcFrameEnvelopeView {
                    direction: IpcFrameDirection::Outbound,
                    operation: outbound_operation,
                    correlation_id: frame_view.correlation_id,
                    idempotency_key: frame_view.idempotency_key,
                    payload_body: b"ok".to_vec(),
                },
            }) {
                Ok(frame) => frame,
                Err(decl_err) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        None,
                        None,
                    ));
                }
            }
        };

        Ok(IpcOutput {
            outbound_frame,
            presence_outcome,
        })
    }

    fn confirm_presence(
        &self,
        input: ConfirmPresenceParams<'_>,
    ) -> Result<IpcPresenceConfirmationOutcome, IpcError> {
        let ConfirmPresenceParams {
            port_params: params,
            frame_view,
            observed_at_unix_millis,
            caller_opt,
            nonce_opt,
            nonce_meta,
            accepted_receipt_form,
        } = input;
        if let Some(meta) = nonce_meta {
            let Some(binding) = Self::control_binding(&params.authority_binding) else {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: frame_view.operation,
                    },
                    caller_opt.take(),
                    nonce_opt.take(),
                ));
            };
            if meta.view.operation != frame_view.operation
                || meta.view.correlation_id != frame_view.correlation_id
                || meta.view.principal != binding.installing_principal
                || !params
                    .plan_params
                    .required_presence_surfaces()
                    .contains(&meta.view.allowed_surface)
            {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: frame_view.operation,
                    },
                    caller_opt.take(),
                    nonce_opt.take(),
                ));
            }
            if self.fault != HarnessFault::AdmitExpiredNonce
                && (observed_at_unix_millis < meta.view.issued_at_unix_millis
                    || observed_at_unix_millis >= meta.view.expires_at_unix_millis)
            {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationExpired {
                        operation: frame_view.operation,
                        expires_at_unix_millis: meta.view.expires_at_unix_millis,
                        observed_at_unix_millis,
                    },
                    caller_opt.take(),
                    nonce_opt.take(),
                ));
            }

            let already_consumed = match self.consumed_nonces.lock() {
                Ok(guard) => guard.contains(&meta.digest),
                Err(_) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::LiveLeaseConflict,
                        caller_opt.take(),
                        nonce_opt.take(),
                    ));
                }
            };
            if already_consumed {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                    caller_opt.take(),
                    nonce_opt.take(),
                ));
            }

            let Some(nonce_owned) = nonce_opt.take() else {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRequired {
                        operation: frame_view.operation,
                    },
                    caller_opt.take(),
                    None,
                ));
            };
            let commit_outcome = match nonce_owned.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(outcome) => outcome,
                Err(err) => {
                    let recovered = err.into_unconsumed();
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                        caller_opt.take(),
                        Some(recovered),
                    ));
                }
            };
            if let Ok(mut guard) = self.consumed_nonces.lock() {
                let _ = guard.insert(meta.digest);
            }
            let _ = caller_opt.take();

            let receipt_form = accepted_receipt_form.unwrap_or(
                IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                    principal_form: binding.installing_principal.form_descriptor(),
                    confirmation_surface: meta.view.allowed_surface,
                },
            );
            let confirmed_ts = if self.fault == HarnessFault::WrongPresenceReceiptTimestamp {
                observed_at_unix_millis.saturating_add(1)
            } else {
                observed_at_unix_millis
            };
            let presence_receipt = if self.fault == HarnessFault::CorruptPresenceReceipt {
                let mut runner = TestRunner::new_with_rng(
                    Config::default(),
                    TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
                );
                let strat = arb_malformed_ipc_presence_receipt_product(receipt_form);
                match strat.new_tree(&mut runner) {
                    Ok(tree) => tree.current(),
                    Err(_) => {
                        return Err(self.make_refusal(
                            IpcLiveRefusalDetail::LiveLeaseConflict,
                            None,
                            None,
                        ));
                    }
                }
            } else {
                match IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
                    form_descriptor: receipt_form,
                    view: IpcPresenceReceiptView {
                        operation: frame_view.operation,
                        correlation_id: frame_view.correlation_id,
                        principal: binding.installing_principal.clone(),
                        confirmation_surface: meta.view.allowed_surface,
                        nonce_digest: meta.digest,
                        confirmed_at_unix_millis: confirmed_ts,
                        consent_trace_recorded: true,
                    },
                }) {
                    Ok(receipt) => receipt,
                    Err(decl_err) => {
                        return Err(self.make_refusal(
                            IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                            None,
                            None,
                        ));
                    }
                }
            };

            let commit_receipt = if self.fault == HarnessFault::WrongCommitMode {
                SingleUseCommitReceipt {
                    form_descriptor: commit_outcome.commit_receipt.form_descriptor,
                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                }
            } else {
                commit_outcome.commit_receipt
            };

            if self.fault != HarnessFault::MissingPresenceConfirmation {
                return Ok(IpcPresenceConfirmationOutcome::Confirmed(
                    IpcConfirmedPresenceOutput {
                        presence_receipt,
                        commit_receipt,
                    },
                ));
            }
            return Ok(IpcPresenceConfirmationOutcome::NotRequired);
        }

        if self.fault == HarnessFault::UnexpectedPresenceConfirmation {
            let receipt_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            };
            let fake_receipt =
                build_ipc_presence_receipt_product(IpcPresenceReceiptConstructorParamsOverrides {
                    form_descriptor: Some(receipt_form),
                    view: None,
                });
            let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 105,
            };
            return Ok(IpcPresenceConfirmationOutcome::Confirmed(
                IpcConfirmedPresenceOutput {
                    presence_receipt: fake_receipt,
                    commit_receipt: SingleUseCommitReceipt {
                        form_descriptor: single_use_form,
                        commit_mode: SingleUseCommitMode::OutputEmission,
                    },
                },
            ));
        }

        Ok(IpcPresenceConfirmationOutcome::NotRequired)
    }
}
