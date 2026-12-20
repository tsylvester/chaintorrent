//! Private `#[cfg(test)]` policy-enforcing [`super::IArtifactVerifierPort`] harness shared across `test_dispatch`, `test_refusals`, and `test_policy_matrix`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor,
    SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
};

use crate::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceFormDescriptor,
    ArtifactVerifierIdentifier, ArtifactVerifierInputSlot, ArtifactVerifierOutput,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParams, SignerTimestampDecision,
    SigningKeyLifecycleState, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationView,
};
use crate::error::{
    ArtifactVerifierError, ArtifactVerifierRecoveryAction, ArtifactVerifierSlotForm,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    PreEffectRefusalDetailErrorParams, RecoverableArtifactVerifierRefusalDetail,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};

use super::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};

#[derive(Debug)]
pub(super) enum TestPortOutcome {
    Verified(ArtifactVerifierOutput),
    Refused(Box<ArtifactVerifierError>),
}

impl TestPortOutcome {
    pub(super) fn expect_verified(self, message: &str) -> ArtifactVerifierOutput {
        let verified = match self {
            Self::Verified(output) => Some(output),
            Self::Refused(_) => None,
        };
        verified.expect(message)
    }

    pub(super) fn expect_refused(self, message: &str) -> ArtifactVerifierError {
        let refused = match self {
            Self::Verified(_) => None,
            Self::Refused(err) => Some(*err),
        };
        refused.expect(message)
    }

    pub(super) const fn is_verified(&self) -> bool {
        match self {
            Self::Verified(_) => true,
            Self::Refused(_) => false,
        }
    }
}

pub(super) const EXPECTED_BUNDLE_DIGEST: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const EXPECTED_SUITE_DIGEST: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x44_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const ACTIVE_SIGNER_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x22_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const RETIRED_SIGNER_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x66_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const REVOKED_SIGNER_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x77_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const UNKNOWN_SIGNER_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x88_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const VERIFICATION_SECRET_16_FORM: SecretFormDescriptor =
    SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
pub(super) const VERIFICATION_TICKET_16_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: VERIFICATION_SECRET_16_FORM,
    };
const VERIFIED_AT_UNIX_MILLIS: u64 = 1_700_000_020_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestMemberFailureReason {
    BundleDigestTampered,
    CompatibilitySuiteDigestTampered,
    ArtifactExceedsCeiling,
    SignatureBundleExceedsCeiling,
    ProvenanceExceedsCeiling,
    TargetMatrixMismatch,
    ReleaseVersionDowngrade,
    UnrecognizedSigner,
    SignerRevoked,
    SigningTimePrecedesValidity,
    SigningTimeExceedsRetirement,
    DecodeOrCommitFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestAdapterMemberError {
    pub(super) verifier: ArtifactVerifierIdentifier,
    pub(super) reason: TestMemberFailureReason,
}

impl Display for TestAdapterMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "test_adapter_member_error(verifier={}, reason={:?})",
            self.verifier.name(),
            self.reason
        )
    }
}

impl Error for TestAdapterMemberError {}

pub(super) struct PolicyEnforcingTestPort {
    verifier: ArtifactVerifierIdentifier,
    expected_bundle_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    seen_keys: Mutex<BTreeMap<ExecutionStageIdempotencyKey, InputFingerprint>>,
}

impl PolicyEnforcingTestPort {
    pub(super) fn new(verifier: ArtifactVerifierIdentifier) -> Self {
        Self {
            verifier,
            expected_bundle_digest: EXPECTED_BUNDLE_DIGEST,
            seen_keys: Mutex::new(BTreeMap::new()),
        }
    }

    fn member_refusal(
        &self,
        reason: TestMemberFailureReason,
        ticket: Option<SingleUseWrapper>,
    ) -> TestPortOutcome {
        TestPortOutcome::Refused(Box::new(ArtifactVerifierError::from_validated(
            ValidatedArtifactVerifierErrorParams {
                spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                    PreEffectMemberSourceErrorParams {
                        disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                        verifier: self.verifier,
                        source: Box::new(TestAdapterMemberError {
                            verifier: self.verifier,
                            reason,
                        }),
                        unconsumed_single_use_ticket: ticket,
                    },
                ),
            },
        )))
    }

    fn detail_refusal(
        detail: RecoverableArtifactVerifierRefusalDetail,
        ticket: Option<SingleUseWrapper>,
    ) -> TestPortOutcome {
        TestPortOutcome::Refused(Box::new(ArtifactVerifierError::from_validated(
            ValidatedArtifactVerifierErrorParams {
                spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                    PreEffectRefusalDetailErrorParams {
                        disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                        detail,
                        unconsumed_single_use_ticket: ticket,
                    },
                ),
            },
        )))
    }

    fn evaluate(
        &self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> TestPortOutcome {
        let ArtifactVerifierPortPayload {
            execution_context,
            input,
        } = payload;
        let forms = input.input_forms();
        let mut ticket = input.single_use_ticket;

        if !params
            .plan_params
            .single_use_ticket_policy()
            .admits_form(forms.single_use_ticket_form)
        {
            return Self::detail_refusal(
                RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(self.verifier),
                    slot_form: ArtifactVerifierSlotForm::from_input_forms(
                        forms,
                        ArtifactVerifierInputSlot::SingleUseTicket,
                    ),
                },
                ticket,
            );
        }

        let exec_key = execution_context.execution_idempotency_key();
        let candidate_fp = execution_context.input_fingerprint();
        let key_conflict = {
            let mut guard = self.seen_keys.lock().expect("test mutex unpoisoned");
            if let Some(recorded_fp) = guard.get(&exec_key) {
                recorded_fp.verify_matches(&candidate_fp).is_err()
            } else {
                guard.insert(exec_key, candidate_fp);
                false
            }
        };
        if key_conflict {
            return Self::detail_refusal(
                RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                ticket,
            );
        }

        if let Some(ref wrapper) = ticket {
            let form = wrapper.form_descriptor();
            if wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: form,
                })
                .is_err()
            {
                return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
            }
        }

        let Ok(bundle_view) =
            input
                .signed_bundle
                .decode_receipt(SignedArtifactBundleReceiptParams {
                    accepted_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                })
        else {
            return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
        };
        let Ok(prov_view) =
            input
                .provenance_bundle
                .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                    accepted_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
                })
        else {
            return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
        };
        let Ok(suite_view) =
            input
                .compatibility_suite
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                })
        else {
            return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
        };
        let Ok(signer_view) =
            input
                .signer_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
        else {
            return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
        };

        let plan = &params.plan_params;
        if bundle_view.artifact_byte_length > plan.max_artifact_bytes() {
            return self.member_refusal(TestMemberFailureReason::ArtifactExceedsCeiling, ticket);
        }
        if bundle_view.signature_bundle_bytes.len() > plan.max_signature_bundle_bytes() {
            return self.member_refusal(
                TestMemberFailureReason::SignatureBundleExceedsCeiling,
                ticket,
            );
        }
        if prov_view.provenance_payload_bytes.len() > plan.max_provenance_payload_bytes() {
            return self.member_refusal(TestMemberFailureReason::ProvenanceExceedsCeiling, ticket);
        }
        if prov_view.bundle_digest != self.expected_bundle_digest {
            return self.member_refusal(TestMemberFailureReason::BundleDigestTampered, ticket);
        }
        if prov_view.compatibility_suite_digest != suite_view.bytes {
            return self.member_refusal(
                TestMemberFailureReason::CompatibilitySuiteDigestTampered,
                ticket,
            );
        }
        if bundle_view.target_os != plan.target_os()
            || bundle_view.target_arch != plan.target_arch()
            || bundle_view.artifact_role != plan.expected_artifact_role()
            || bundle_view.update_channel != plan.required_update_channel()
            || bundle_view.signer_scheme != signer_view.scheme_id
            || bundle_view.signer_key_commitment != signer_view.commitment
        {
            return self.member_refusal(TestMemberFailureReason::TargetMatrixMismatch, ticket);
        }
        if let Some(floor) = plan.installed_version_floor()
            && !bundle_view
                .release_version
                .satisfies_floor(floor, plan.downgrade_policy())
        {
            return self.member_refusal(TestMemberFailureReason::ReleaseVersionDowngrade, ticket);
        }

        let Ok(signer_key_id) = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
            scheme_id: bundle_view.signer_scheme,
            key_commitment: bundle_view.signer_key_commitment,
        }) else {
            return self.member_refusal(TestMemberFailureReason::UnrecognizedSigner, ticket);
        };
        let Some(rule) = plan.trusted_signers().get(&signer_key_id) else {
            return self.member_refusal(TestMemberFailureReason::UnrecognizedSigner, ticket);
        };
        let lifecycle_state = match rule.evaluate_signing_time(prov_view.signed_at_unix_millis) {
            SignerTimestampDecision::ActiveWindowAdmitted => SigningKeyLifecycleState::Active,
            SignerTimestampDecision::HistoricalWindowAdmitted => {
                SigningKeyLifecycleState::RetiredHistorical
            }
            SignerTimestampDecision::SignerRevoked => {
                return self.member_refusal(TestMemberFailureReason::SignerRevoked, ticket);
            }
            SignerTimestampDecision::PrecedesKeyValidity => {
                return self
                    .member_refusal(TestMemberFailureReason::SigningTimePrecedesValidity, ticket);
            }
            SignerTimestampDecision::ExceedsKeyRetirement => {
                return self.member_refusal(
                    TestMemberFailureReason::SigningTimeExceedsRetirement,
                    ticket,
                );
            }
            SignerTimestampDecision::ZeroSigningTimestamp => {
                return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
            }
        };

        let Ok(verified_attestation) =
            VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
                form_descriptor: plan.expected_output_attestation_form(),
                view: VerifiedArtifactAttestationView {
                    verifier: self.verifier,
                    target_os: bundle_view.target_os,
                    target_arch: bundle_view.target_arch,
                    artifact_role: bundle_view.artifact_role,
                    update_channel: bundle_view.update_channel,
                    release_version: bundle_view.release_version,
                    artifact_byte_length: bundle_view.artifact_byte_length,
                    artifact_sha512_digest: bundle_view.artifact_sha512_digest,
                    verified_signer_scheme: bundle_view.signer_scheme,
                    verified_signer_key_commitment: bundle_view.signer_key_commitment,
                    signer_lifecycle_state: lifecycle_state,
                    compatibility_suite_digest: suite_view.bytes,
                    verified_at_unix_millis: VERIFIED_AT_UNIX_MILLIS,
                },
            })
        else {
            return self.member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, ticket);
        };

        let single_use_commit_receipt = match ticket.take() {
            Some(wrapper) => match wrapper.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => Some(receipt),
                Err(_) => {
                    return self
                        .member_refusal(TestMemberFailureReason::DecodeOrCommitFailure, None);
                }
            },
            None => None,
        };

        TestPortOutcome::Verified(ArtifactVerifierOutput {
            verified_attestation,
            single_use_commit_receipt,
        })
    }
}

impl IArtifactVerifierPort for PolicyEnforcingTestPort {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        let outcome = self.evaluate(params, payload);
        Box::pin(async move {
            match outcome {
                TestPortOutcome::Verified(output) => Ok(output),
                TestPortOutcome::Refused(err) => Err(*err),
            }
        })
    }
}

pub(super) struct BuiltMemberRefusalAssertion {
    pub(super) case_name: &'static str,
    pub(super) params: ArtifactVerifierPortParams,
    pub(super) payload: ArtifactVerifierPortPayload,
    pub(super) expected_error: ArtifactVerifierError,
    pub(super) expected_member: TestAdapterMemberError,
    pub(super) expected_recovered_ticket: SingleUseWrapper,
}

pub(super) fn assert_member_value_refusal(
    port: &dyn IArtifactVerifierPort,
    assertion: BuiltMemberRefusalAssertion,
) {
    let BuiltMemberRefusalAssertion {
        case_name,
        params,
        payload,
        expected_error,
        expected_member,
        expected_recovered_ticket,
    } = assertion;
    let actual_err = poll_ready_send_future(port.verify_artifact(params, payload)).expect_refused(
        &format!("policy violation must be refused fail-closed for {case_name}"),
    );
    assert_eq!(
        actual_err, expected_error,
        "outer error mismatch for {case_name}"
    );
    assert_eq!(
        actual_err.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
        "recovery action mismatch for {case_name}"
    );
    assert_eq!(
        actual_err.downcast_member_source_ref::<TestAdapterMemberError>(),
        Some(&expected_member),
        "member source mismatch for {case_name}"
    );
    let split = actual_err.split_unconsumed_single_use_ticket();
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(expected_recovered_ticket),
        "recovered ticket mismatch for {case_name}"
    );
}

pub(super) fn poll_ready_send_future(
    mut future: ArtifactVerifierCallFuture<'_>,
) -> TestPortOutcome {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&future);
    let mut cx = Context::from_waker(Waker::noop());
    let ready = match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(Ok(output)) => Some(TestPortOutcome::Verified(output)),
        Poll::Ready(Err(err)) => Some(TestPortOutcome::Refused(Box::new(err))),
        Poll::Pending => None,
    };
    ready.expect("test port future must resolve immediately")
}
