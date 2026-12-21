//! Private `#[cfg(test)]` async poller and configurable test [`IArtifactVerifierPort`] harness shared across `call` unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams, SignatureSchemeId,
};

use crate::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactReleaseVersionConstructorParamsOverrides,
    ArtifactVerifierDeclaration, ArtifactVerifierIdentifier, ArtifactVerifierInputSlot,
    ArtifactVerifierOutput, ArtifactVerifierPlanParams, CanonicalMemberDeclarationParams,
    SignedArtifactBundleReceiptParams, SignerTimestampDecision, SigningKeyLifecycleState,
    TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationConstructorParams, VerifiedArtifactAttestationView,
    build_artifact_release_version,
};
use crate::error::{
    ArtifactVerifierError, ArtifactVerifierSlotForm, PreEffectArtifactVerifierDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};
use crate::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};

pub(super) use super::test_harness_faults::TestPortFault;
use super::test_harness_faults::build_faulted_verified_output;

pub(super) const ACTIVE_SIGNER_BYTE: u8 = 0x22;
pub(super) const RETIRED_SIGNER_BYTE: u8 = 0x66;
pub(super) const REVOKED_SIGNER_BYTE: u8 = 0x77;
pub(super) const EXPECTED_SUITE_DIGEST_BYTE: u8 = 0x44;
pub(super) const VERIFIED_AT_UNIX_MILLIS: u64 = 1_700_000_020_000;
const MAX_POLL_STEPS: usize = 8;

/// Draws one deterministic value from a `proptest` strategy without nondeterministic RNG state.
pub(super) fn sample_from_strategy<S: Strategy>(strategy: S) -> S::Value {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .expect("deterministic proptest draw succeeds")
        .current()
}

/// Polls any `Send` future synchronously to completion with bounded step count (never waiting on real time).
pub(super) fn poll_send_future<F: Future + Send>(fut: F) -> F::Output {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fut);
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 0..MAX_POLL_STEPS {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(output) => {
                resolved = Some(output);
                break;
            }
            Poll::Pending => {}
        }
    }
    resolved.expect("test future did not resolve within bounded poll steps")
}

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestPortError {
    pub(super) code: u16,
}

impl Display for TestPortError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "test_port_error({})", self.code)
    }
}

impl Error for TestPortError {}

pub(super) struct ConfigurableTestPort {
    verifier: ArtifactVerifierIdentifier,
    declaration: ArtifactVerifierDeclaration,
    fault: TestPortFault,
    call_count: AtomicUsize,
    seen_keys: Mutex<BTreeMap<ExecutionStageIdempotencyKey, InputFingerprint>>,
}

impl ConfigurableTestPort {
    pub(super) fn new(verifier: ArtifactVerifierIdentifier, fault: TestPortFault) -> Self {
        Self {
            verifier,
            declaration: ArtifactVerifierDeclaration::from_profile(
                CanonicalMemberDeclarationParams {
                    identifier: verifier,
                },
            ),
            fault,
            call_count: AtomicUsize::new(0),
            seen_keys: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn forced_valid_output(
        &self,
        plan_snapshot: &ArtifactVerifierPlanParams,
    ) -> ArtifactVerifierOutput {
        let attestation =
            VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
                form_descriptor: plan_snapshot.expected_output_attestation_form(),
                view: VerifiedArtifactAttestationView {
                    verifier: self.verifier,
                    target_os: plan_snapshot.target_os(),
                    target_arch: plan_snapshot.target_arch(),
                    artifact_role: plan_snapshot.expected_artifact_role(),
                    update_channel: plan_snapshot.required_update_channel(),
                    release_version: build_artifact_release_version(
                        ArtifactReleaseVersionConstructorParamsOverrides::default(),
                    ),
                    artifact_byte_length: 1_024,
                    artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                    verified_signer_scheme: SignatureSchemeId::MlDsa87,
                    verified_signer_key_commitment: [ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                    signer_lifecycle_state: SigningKeyLifecycleState::Active,
                    compatibility_suite_digest: [EXPECTED_SUITE_DIGEST_BYTE;
                        BYTES64_IDENTIFIER_BYTES],
                    verified_at_unix_millis: VERIFIED_AT_UNIX_MILLIS,
                },
            })
            .expect("forced attestation valid");
        ArtifactVerifierOutput {
            verified_attestation: attestation,
            single_use_commit_receipt: None,
        }
    }

    fn value_refusal_or_forced_ok(
        &self,
        plan: &ArtifactVerifierPlanParams,
        code: u16,
        ticket: Option<SingleUseWrapper>,
    ) -> Result<ArtifactVerifierOutput, Box<ArtifactVerifierError>> {
        if matches!(self.fault, TestPortFault::ForceSucceedEvenOnInvalid) {
            Ok(self.forced_valid_output(plan))
        } else {
            Err(Box::new(self.member_error(
                PreEffectArtifactVerifierDisposition::ValueRefusal,
                code,
                ticket,
            )))
        }
    }

    fn value_refusal_detail_error(
        detail: RecoverableArtifactVerifierRefusalDetail,
        ticket: Option<SingleUseWrapper>,
    ) -> ArtifactVerifierError {
        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
            spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                PreEffectRefusalDetailErrorParams {
                    disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                    detail,
                    unconsumed_single_use_ticket: ticket,
                },
            ),
        })
    }

    fn member_error(
        &self,
        disposition: PreEffectArtifactVerifierDisposition,
        code: u16,
        ticket: Option<SingleUseWrapper>,
    ) -> ArtifactVerifierError {
        let adjusted_ticket = if matches!(self.fault, TestPortFault::DropTicketOnRefusal) {
            None
        } else if matches!(self.fault, TestPortFault::MutateTicketBytesOnRefusal) {
            ticket.map(|orig| match orig.form_descriptor() {
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind,
                    declared_byte_length,
                } => build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind,
                        declared_byte_length,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![
                        0xEE_u8;
                        declared_byte_length
                    ])),
                }),
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    let len = secret_form.declared_byte_length();
                    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0xEE_u8; len]),
                    });
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(orig.form_descriptor()),
                        material: Some(SingleUseMaterial::Secret(secret)),
                    })
                }
            })
        } else {
            ticket
        };
        let adjusted_disposition =
            if matches!(self.fault, TestPortFault::ReturnPreEffectFailureOnRefusal) {
                PreEffectArtifactVerifierDisposition::PreEffectFailure
            } else {
                disposition
            };
        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                PreEffectMemberSourceErrorParams {
                    disposition: adjusted_disposition,
                    verifier: self.verifier,
                    source: Box::new(TestPortError { code }),
                    unconsumed_single_use_ticket: adjusted_ticket,
                },
            ),
        })
    }

    fn evaluate(
        &self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> Result<ArtifactVerifierOutput, Box<ArtifactVerifierError>> {
        let forms = payload.input.input_forms();
        let ticket = payload.input.single_use_ticket;

        if let TestPortFault::ForcePreEffectFailure { code } = self.fault {
            return Err(Box::new(self.member_error(
                PreEffectArtifactVerifierDisposition::PreEffectFailure,
                code,
                ticket,
            )));
        }
        if let TestPortFault::ForceValueRefusal { code } = self.fault {
            return Err(Box::new(self.member_error(
                PreEffectArtifactVerifierDisposition::ValueRefusal,
                code,
                ticket,
            )));
        }

        let acceptance = admit_artifact_verifier_composition(
            &ArtifactVerifierAcceptanceDeps {},
            ArtifactVerifierAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
            },
            ArtifactVerifierAcceptancePayload {
                input_forms: forms,
                execution_scope: payload
                    .execution_context
                    .execution_idempotency_key()
                    .scope_kind(),
                declared_provenance: None,
            },
        );
        if let Err(composition_refusal) = acceptance {
            if matches!(self.fault, TestPortFault::SkipReceiptAcceptance) {
                return Ok(self.forced_valid_output(&params.plan_params));
            }
            if matches!(self.fault, TestPortFault::MisclassifyReceiptFormSlot) {
                let wrong_err = match composition_refusal.failed_slot() {
                    Some(ArtifactVerifierInputSlot::SignedBundle) => {
                        Self::value_refusal_detail_error(
                            RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                verifier: Some(self.verifier),
                                slot_form: ArtifactVerifierSlotForm::ProvenanceBundle {
                                    received_form: forms.provenance_form,
                                },
                            },
                            ticket,
                        )
                    }
                    Some(other_slot) => Self::value_refusal_detail_error(
                        RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                            verifier: Some(self.verifier),
                            slot_form: ArtifactVerifierSlotForm::from_input_forms(
                                forms, other_slot,
                            ),
                        },
                        ticket,
                    ),
                    None => self.member_error(
                        PreEffectArtifactVerifierDisposition::ValueRefusal,
                        99,
                        ticket,
                    ),
                };
                return Err(Box::new(wrong_err));
            }
            let refusal_err = match composition_refusal.failed_slot() {
                Some(offending_slot) => Self::value_refusal_detail_error(
                    RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(self.verifier),
                        slot_form: ArtifactVerifierSlotForm::from_input_forms(
                            forms,
                            offending_slot,
                        ),
                    },
                    ticket,
                ),
                None => {
                    ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                            PreEffectMemberSourceErrorParams {
                                disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                verifier: self.verifier,
                                source: Box::new(composition_refusal),
                                unconsumed_single_use_ticket: ticket,
                            },
                        ),
                    })
                }
            };
            return Err(Box::new(refusal_err));
        }

        let exec_key = payload.execution_context.execution_idempotency_key();
        let fp = payload.execution_context.input_fingerprint();
        if let Ok(mut guard) = self.seen_keys.lock() {
            if let Some(&prior_fp) = guard.get(&exec_key) {
                if prior_fp != fp {
                    return Err(Box::new(Self::value_refusal_detail_error(
                        RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                        ticket,
                    )));
                }
            } else {
                guard.insert(exec_key, fp);
            }
        }

        let plan = &params.plan_params;
        let Ok(bundle) =
            payload
                .input
                .signed_bundle
                .decode_receipt(SignedArtifactBundleReceiptParams {
                    accepted_form: forms.bundle_form,
                })
        else {
            return self.value_refusal_or_forced_ok(plan, 10, ticket);
        };
        let Ok(prov) =
            payload
                .input
                .provenance_bundle
                .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                    accepted_form: forms.provenance_form,
                })
        else {
            return self.value_refusal_or_forced_ok(plan, 11, ticket);
        };
        let Ok(suite) =
            payload
                .input
                .compatibility_suite
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: forms.compatibility_suite_form,
                })
        else {
            return self.value_refusal_or_forced_ok(plan, 12, ticket);
        };
        let Ok(signer) = payload.input.signer_key_commitment.decode_receipt(
            HandshakeKeyCommitmentReceiptParams {
                accepted_form: forms.signer_commitment_form,
            },
        ) else {
            return self.value_refusal_or_forced_ok(plan, 13, ticket);
        };
        if let Some(anchor) = payload.input.rotation_anchor.as_ref()
            && anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: anchor.form_descriptor(),
                })
                .is_err()
        {
            return self.value_refusal_or_forced_ok(plan, 14, ticket);
        }
        if bundle.target_os != plan.target_os()
            || bundle.target_arch != plan.target_arch()
            || bundle.artifact_role != plan.expected_artifact_role()
            || bundle.update_channel != plan.required_update_channel()
            || bundle.artifact_byte_length > plan.max_artifact_bytes()
            || bundle.signature_bundle_bytes.len() > plan.max_signature_bundle_bytes()
            || prov.provenance_payload_bytes.len() > plan.max_provenance_payload_bytes()
            || prov.compatibility_suite_digest != suite.bytes
            || bundle.signer_scheme != signer.scheme_id
            || bundle.signer_key_commitment != signer.commitment
        {
            return self.value_refusal_or_forced_ok(plan, 20, ticket);
        }
        if let Some(floor) = plan.installed_version_floor()
            && !bundle
                .release_version
                .satisfies_floor(floor, plan.downgrade_policy())
        {
            return self.value_refusal_or_forced_ok(plan, 21, ticket);
        }
        let Ok(signer_id) = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
            scheme_id: signer.scheme_id,
            key_commitment: signer.commitment,
        }) else {
            return self.value_refusal_or_forced_ok(plan, 22, ticket);
        };
        let Some(rule) = plan.trusted_signers().get(&signer_id) else {
            return self.value_refusal_or_forced_ok(plan, 23, ticket);
        };
        let lifecycle = match rule.evaluate_signing_time(prov.signed_at_unix_millis) {
            SignerTimestampDecision::ActiveWindowAdmitted => SigningKeyLifecycleState::Active,
            SignerTimestampDecision::HistoricalWindowAdmitted => {
                SigningKeyLifecycleState::RetiredHistorical
            }
            SignerTimestampDecision::SignerRevoked
            | SignerTimestampDecision::PrecedesKeyValidity
            | SignerTimestampDecision::ExceedsKeyRetirement
            | SignerTimestampDecision::ZeroSigningTimestamp => {
                return self.value_refusal_or_forced_ok(plan, 24, ticket);
            }
        };

        let expected_form = plan.expected_output_attestation_form();
        let att_view = VerifiedArtifactAttestationView {
            verifier: self.verifier,
            target_os: bundle.target_os,
            target_arch: bundle.target_arch,
            artifact_role: bundle.artifact_role,
            update_channel: bundle.update_channel,
            release_version: bundle.release_version,
            artifact_byte_length: bundle.artifact_byte_length,
            artifact_sha512_digest: bundle.artifact_sha512_digest,
            verified_signer_scheme: signer.scheme_id,
            verified_signer_key_commitment: signer.commitment,
            signer_lifecycle_state: lifecycle,
            compatibility_suite_digest: suite.bytes,
            verified_at_unix_millis: VERIFIED_AT_UNIX_MILLIS,
        };
        Ok(build_faulted_verified_output(
            self.verifier,
            self.fault,
            expected_form,
            att_view,
            ticket,
        ))
    }
}

impl IArtifactVerifierPort for ConfigurableTestPort {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let should_yield = matches!(self.fault, TestPortFault::YieldOnceBeforeSuccess);
        Box::pin(async move {
            if should_yield {
                YieldOnce { yielded: false }.await;
            }
            self.evaluate(params, payload).map_err(|err| *err)
        })
    }
}
