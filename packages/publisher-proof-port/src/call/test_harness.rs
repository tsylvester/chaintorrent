//! Local test `IPublisherProofPort` stubs and registry fixtures for [`super`] unit tests.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    PublisherProofCompositionRefusal, admit_publisher_proof_composition,
};
use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofDeclarationError,
    PublisherProofEvidenceProduct, PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView,
    PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofVerdictConstructorParams, PublisherProofVerdictFormDescriptor,
    PublisherProofVerdictProduct, PublisherProofVerdictView, VerifiedMaintainerOauthVerdictView,
    VerifiedProvenanceVerdictView, build_publisher_proof_verdict_product,
    build_publisher_proof_verdict_product_from_bytes,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
    PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
};
use crate::port::{
    IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
    PublisherProofPortPayload,
};

use super::interface::{
    PublisherProofCallDeps, PublisherProofPortHandle, PublisherProofRegisteredMember,
};

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready future unexpectedly returned Poll::Pending"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StubOpaqueMemberFailure(pub(super) u16);

impl Display for StubOpaqueMemberFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "stub_opaque_member_failure({})", self.0)
    }
}

impl Error for StubOpaqueMemberFailure {}

#[derive(Clone)]
pub(super) enum StubPortMode {
    Conformant,
    WrongVerdictForm(PublisherProofVerdictFormDescriptor),
    OpaqueMemberError(PublisherProofDisposition),
    CorruptVerdictBytes,
    TamperedPackageName,
    OversizeValidityWindow,
    FailOpenOnAllInputs,
    WrongRefusalDisposition(PublisherProofDisposition),
    RejectSpecificEvidence(PublisherProofEvidenceProduct),
    AlwaysPending,
}

pub(super) struct StubPublisherProofPort {
    pub(super) declaration: PublisherProofMemberDeclaration,
    pub(super) mode: StubPortMode,
    pub(super) invocations: Arc<AtomicUsize>,
}

impl StubPublisherProofPort {
    pub(super) fn handle_with_counter(
        declaration: PublisherProofMemberDeclaration,
        mode: StubPortMode,
    ) -> (PublisherProofPortHandle, Arc<AtomicUsize>) {
        let invocations = Arc::new(AtomicUsize::new(0));
        let port: PublisherProofPortHandle = Arc::new(Self {
            declaration,
            mode,
            invocations: Arc::clone(&invocations),
        });
        (port, invocations)
    }
}

struct PendingForeverFuture;

impl Future for PendingForeverFuture {
    type Output = crate::port::PublisherProofPortReturn;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

fn verdict_from_decoded(
    decoded: PublisherProofEvidenceView,
    params: PublisherProofPortParams,
    tamper_package_name: bool,
    oversize_window: bool,
) -> Result<PublisherProofVerdictProduct, PublisherProofError> {
    let window = if oversize_window {
        params
            .plan_params
            .max_proof_validity_window_seconds()
            .saturating_add(1)
    } else {
        params.plan_params.max_proof_validity_window_seconds()
    };
    let digest = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x7A_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    match decoded {
        PublisherProofEvidenceView::SigstoreProvenance(view) => {
            let expires_at = view.presented_at_unix_seconds.saturating_add(window);
            let form = PublisherProofVerdictFormDescriptor::Provenance {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
                transparency_policy: view.transparency_policy,
            };
            let package_name = if tamper_package_name {
                "tampered-package".to_owned()
            } else {
                view.package_name
            };
            PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                form_descriptor: form,
                view: PublisherProofVerdictView::Provenance(VerifiedProvenanceVerdictView {
                    purpose: view.purpose,
                    transparency_policy: view.transparency_policy,
                    authority_posture: view.purpose.required_authority_posture(),
                    proof_class: ClaimProofClassIdentifier::Provenance,
                    claimant_principal: view.claimant_principal,
                    package_namespace: view.package_namespace,
                    package_name,
                    claim_set_root: view.target_version_range_digest,
                    covered_version_count: 1,
                    upstream_attestation_presence: view.upstream_attestation_presence,
                    verified_repository_uri: view.repository_uri,
                    sigstore_bundle_digest: digest,
                    verified_at_unix_seconds: view.presented_at_unix_seconds,
                    expires_at_unix_seconds: expires_at,
                }),
            })
            .map_err(|err| {
                PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                    disposition: PublisherProofDisposition::ValueRefusal,
                    member_identifier: Some(PublisherProofIdentifier::Provenance),
                    detail: PublisherProofRefusalDetail::Declaration(err),
                })
            })
        }
        PublisherProofEvidenceView::MaintainerOauth(view) => {
            let expires_at = view.presented_at_unix_seconds.saturating_add(window);
            let form = PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
            };
            let package_name = if tamper_package_name {
                "tampered-package".to_owned()
            } else {
                view.package_name
            };
            PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                form_descriptor: form,
                view: PublisherProofVerdictView::MaintainerOauth(
                    VerifiedMaintainerOauthVerdictView {
                        purpose: view.purpose,
                        authority_posture: view.purpose.required_authority_posture(),
                        proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                        claimant_principal: view.claimant_principal,
                        package_namespace: view.package_namespace,
                        package_name,
                        claim_set_root: view.target_version_range_digest,
                        covered_version_count: 1,
                        upstream_attestation_presence: view.upstream_attestation_presence,
                        maintainer_verification_digest: digest,
                        verified_at_unix_seconds: view.presented_at_unix_seconds,
                        expires_at_unix_seconds: expires_at,
                    },
                ),
            })
            .map_err(|err| {
                PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                    disposition: PublisherProofDisposition::ValueRefusal,
                    member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
                    detail: PublisherProofRefusalDetail::Declaration(err),
                })
            })
        }
    }
}

fn refusal_from_composition(
    declaration: &PublisherProofMemberDeclaration,
    refusal: PublisherProofCompositionRefusal,
    disposition: PublisherProofDisposition,
) -> PublisherProofError {
    let member_id = Some(declaration.identifier());
    let detail = match refusal {
        PublisherProofCompositionRefusal::MemberBelowMinimumStrength {
            member_proof_class,
            minimum_proof_class,
            ..
        } => PublisherProofRefusalDetail::InsufficientProofStrength {
            minimum_proof_class,
            presented_proof_class: member_proof_class,
        },
        PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
            member,
            provenance_availability,
        } => PublisherProofRefusalDetail::ProvenanceRequired {
            availability: provenance_availability,
            presented_identifier: member,
        },
        PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit {
            requested_seconds,
            member_max_seconds,
            ..
        } => PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                actual_seconds: requested_seconds,
                min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                max_seconds: member_max_seconds,
            },
        ),
        PublisherProofCompositionRefusal::EvidenceProofClassMismatch {
            expected_proof_class,
            actual_proof_class,
            ..
        } => PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ProofClassMismatch {
                expected_class: expected_proof_class,
                actual_class: actual_proof_class,
            },
        ),
        PublisherProofCompositionRefusal::EvidencePurposeMismatch {
            expected_purpose,
            expected_authority_posture,
            actual_authority_posture,
            ..
        } => PublisherProofRefusalDetail::AuthorityPostureMismatch {
            purpose: expected_purpose,
            expected_posture: expected_authority_posture,
            actual_posture: actual_authority_posture,
        },
        PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch {
            expected_principal_form,
            actual_principal_form,
            ..
        } => PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::PrincipalFormMismatch {
                expected_form: expected_principal_form,
                actual_form: actual_principal_form,
            },
        ),
        PublisherProofCompositionRefusal::UndeclaredEvidenceForm {
            slot,
            evidence_form,
            ..
        } => match declaration.accepted_evidence_forms().iter().next().copied() {
            Some(expected_form) => PublisherProofRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
                expected_form,
                actual_form: evidence_form,
            },
            None => PublisherProofRefusalDetail::Declaration(
                PublisherProofDeclarationError::EmptyDeclaredFormSet,
            ),
        },
    };
    PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition,
        member_identifier: member_id,
        detail,
    })
}

impl IPublisherProofPort for StubPublisherProofPort {
    fn verify_proof<'a>(
        &'a self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a> {
        let declaration = self.declaration.clone();
        let mode = self.mode.clone();
        let invocations = Arc::clone(&self.invocations);
        if matches!(mode, StubPortMode::AlwaysPending) {
            return Box::pin(PendingForeverFuture);
        }
        Box::pin(async move {
            invocations.fetch_add(1, Ordering::Relaxed);
            match mode {
                StubPortMode::AlwaysPending => {
                    unreachable!("AlwaysPending returns before boxing")
                }
                StubPortMode::OpaqueMemberError(disposition) => {
                    Err(PublisherProofError::from_member_source(
                        PublisherProofMemberSourceErrorParams {
                            disposition,
                            member_identifier: declaration.identifier(),
                            source: Box::new(StubOpaqueMemberFailure(42)),
                        },
                    ))
                }
                StubPortMode::WrongVerdictForm(wrong_form) => {
                    Ok(build_publisher_proof_verdict_product(
                        crate::declaration::PublisherProofVerdictConstructorParamsOverrides {
                            form_descriptor: Some(wrong_form),
                            view: None,
                        },
                    ))
                }
                StubPortMode::CorruptVerdictBytes => {
                    let expected_form = payload.evidence.form_descriptor().emitted_verdict_form();
                    Ok(build_publisher_proof_verdict_product_from_bytes(
                        expected_form,
                        vec![0xFF_u8; 4],
                    ))
                }
                StubPortMode::FailOpenOnAllInputs => {
                    let expected_form = payload.evidence.form_descriptor().emitted_verdict_form();
                    Ok(build_publisher_proof_verdict_product(
                        crate::declaration::PublisherProofVerdictConstructorParamsOverrides {
                            form_descriptor: Some(expected_form),
                            view: None,
                        },
                    ))
                }
                StubPortMode::RejectSpecificEvidence(ref target) if &payload.evidence == target => {
                    Err(PublisherProofError::from_member_source(
                        PublisherProofMemberSourceErrorParams {
                            disposition: PublisherProofDisposition::PreEffectFailure,
                            member_identifier: declaration.identifier(),
                            source: Box::new(StubOpaqueMemberFailure(99)),
                        },
                    ))
                }
                StubPortMode::Conformant
                | StubPortMode::TamperedPackageName
                | StubPortMode::OversizeValidityWindow
                | StubPortMode::WrongRefusalDisposition(_)
                | StubPortMode::RejectSpecificEvidence(_) => {
                    let refusal_disp = match mode {
                        StubPortMode::WrongRefusalDisposition(d) => d,
                        StubPortMode::Conformant
                        | StubPortMode::WrongVerdictForm(_)
                        | StubPortMode::OpaqueMemberError(_)
                        | StubPortMode::CorruptVerdictBytes
                        | StubPortMode::TamperedPackageName
                        | StubPortMode::OversizeValidityWindow
                        | StubPortMode::FailOpenOnAllInputs
                        | StubPortMode::RejectSpecificEvidence(_)
                        | StubPortMode::AlwaysPending => PublisherProofDisposition::ValueRefusal,
                    };
                    let accepted = admit_publisher_proof_composition(
                        &PublisherProofAcceptanceDeps {},
                        PublisherProofAcceptanceParams {
                            declaration: declaration.clone(),
                            plan_params: params.plan_params,
                        },
                        PublisherProofAcceptancePayload {
                            evidence_form: payload.evidence.form_descriptor(),
                        },
                    )
                    .map_err(|refusal| {
                        refusal_from_composition(&declaration, refusal, refusal_disp)
                    })?;
                    let decoded = payload
                        .evidence
                        .decode_receipt(PublisherProofEvidenceReceiptParams {
                            accepted_form: accepted.evidence_form,
                        })
                        .map_err(|err| {
                            PublisherProofError::from_refusal_detail(
                                PublisherProofRefusalErrorParams {
                                    disposition: refusal_disp,
                                    member_identifier: Some(declaration.identifier()),
                                    detail: PublisherProofRefusalDetail::Declaration(err),
                                },
                            )
                        })?;
                    let tamper = matches!(mode, StubPortMode::TamperedPackageName);
                    let oversize = matches!(mode, StubPortMode::OversizeValidityWindow);
                    verdict_from_decoded(decoded, params, tamper, oversize)
                }
            }
        })
    }
}

pub(super) fn deps_with_member(
    key: PublisherProofIdentifier,
    declaration: PublisherProofMemberDeclaration,
    port: PublisherProofPortHandle,
) -> PublisherProofCallDeps {
    PublisherProofCallDeps {
        members: BTreeMap::from([(key, PublisherProofRegisteredMember { declaration, port })]),
    }
}
