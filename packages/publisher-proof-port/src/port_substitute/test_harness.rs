//! Local test harnesses, synchronous ready-future poller, outer-edge substitute wiring, and configurable fault-injection [`IPublisherProofPort`] for [`super`] unit tests.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::call::{
    PublisherProofCallDeps, PublisherProofPortHandle, PublisherProofRegisteredMember,
};
use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceFormDescriptor, PublisherProofEvidenceProduct,
    PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofMemberDeclaration, PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParamsOverrides,
    PublisherProofPurpose, PublisherProofVerdictConstructorParams,
    PublisherProofVerdictFormDescriptor, PublisherProofVerdictProduct, PublisherProofVerdictView,
    SigstoreTransparencyPolicy, VerifiedMaintainerOauthVerdictView, VerifiedProvenanceVerdictView,
    build_publisher_proof_evidence_product, build_publisher_proof_evidence_product_from_secret,
    build_publisher_proof_member_declaration, build_publisher_proof_plan_params,
    build_publisher_proof_verdict_product, build_publisher_proof_verdict_product_from_bytes,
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
    InMemoryPublisherProofPortSubstitute, PublisherProofOuterEdgeScenario,
    PublisherProofSubstituteServiceMode,
};
use super::interface_contract::PublisherProofOuterEdgePortRegistry;
use super::mock::{
    PublisherProofSubstituteConstructorParamsOverrides,
    PublisherProofSubstituteInitialStateOverrides, build_in_memory_publisher_proof_port_substitute,
    build_publisher_proof_substitute_initial_state,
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

pub(super) fn verification_token(bytes: &[u8]) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: bytes.len(),
        }),
        secret_bytes: Some(bytes.to_vec()),
    })
}

pub(super) fn malformed_evidence(
    form: PublisherProofEvidenceFormDescriptor,
) -> PublisherProofEvidenceProduct {
    build_publisher_proof_evidence_product_from_secret(
        form,
        verification_token(&[0xFF_u8, 0x00, 0xAA, 0x55, 0x11, 0x22, 0x33, 0x44]),
    )
}

pub(super) fn declaration_for(
    identifier: PublisherProofIdentifier,
) -> PublisherProofMemberDeclaration {
    build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(identifier),
            ..Default::default()
        },
    )
}

pub(super) fn plan_for(
    identifier: PublisherProofIdentifier,
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
) -> PublisherProofPlanParams {
    let (provenance_availability, minimum_proof_class) = match identifier {
        PublisherProofIdentifier::Provenance => (
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
        ),
        PublisherProofIdentifier::MaintainerOauth => (
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
        ),
    };
    build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
        proof_purpose: Some(purpose),
        authority_posture: Some(purpose.required_authority_posture()),
        principal_form: Some(principal_form),
        provenance_availability: Some(provenance_availability),
        minimum_proof_class: Some(minimum_proof_class),
        max_proof_validity_window_seconds: Some(3_600),
    })
}

pub(super) fn evidence_form_for(
    identifier: PublisherProofIdentifier,
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
) -> PublisherProofEvidenceFormDescriptor {
    match identifier {
        PublisherProofIdentifier::Provenance => {
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose,
                principal_form,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }
        }
        PublisherProofIdentifier::MaintainerOauth => {
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose,
                principal_form,
            }
        }
    }
}

pub(super) fn deps_for_substitute(
    substitute: Arc<InMemoryPublisherProofPortSubstitute>,
) -> PublisherProofCallDeps {
    let identifier = substitute.identifier();
    let declaration = substitute.declaration().clone();
    let port: PublisherProofPortHandle = substitute;
    PublisherProofCallDeps {
        members: BTreeMap::from([(
            identifier,
            PublisherProofRegisteredMember { declaration, port },
        )]),
    }
}

pub(super) fn outer_edge_ports_for(
    declaration: &PublisherProofMemberDeclaration,
) -> PublisherProofOuterEdgePortRegistry {
    let make = |mode: PublisherProofSubstituteServiceMode| -> PublisherProofPortHandle {
        Arc::new(build_in_memory_publisher_proof_port_substitute(
            PublisherProofSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_state: Some(build_publisher_proof_substitute_initial_state(
                    PublisherProofSubstituteInitialStateOverrides {
                        service_mode: Some(mode),
                        ..Default::default()
                    },
                )),
            },
        ))
    };
    BTreeMap::from([
        (
            PublisherProofOuterEdgeScenario::UpstreamUnavailable,
            make(PublisherProofSubstituteServiceMode::UpstreamUnavailable),
        ),
        (
            PublisherProofOuterEdgeScenario::DeadlineExceeded,
            make(PublisherProofSubstituteServiceMode::DeadlineExceeded),
        ),
        (
            PublisherProofOuterEdgeScenario::AuthoritativeRefusal,
            make(PublisherProofSubstituteServiceMode::AuthoritativeServiceRefusal),
        ),
    ])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FaultyMemberError(pub(super) String);

impl Display for FaultyMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for FaultyMemberError {}

#[derive(Clone)]
pub(super) enum FaultyPortBehavior {
    AlwaysReject(PublisherProofDisposition),
    RejectOnSecondCall(PublisherProofDisposition),
    CorruptVerdict,
    TamperedPackageName,
    OversizedWindow,
    NonDeterministicRepeat,
    LeakDiagnosticText(String),
    LeakOnPurposeMismatch(String),
    FailOpenOnAll,
    WrongRefusalDisposition(PublisherProofDisposition),
    OuterEdgeWithoutMemberSource(PublisherProofDisposition),
    FailAfterFirstDrop,
}

pub(super) struct FaultyPort {
    pub(super) inner: Arc<InMemoryPublisherProofPortSubstitute>,
    pub(super) behavior: FaultyPortBehavior,
    pub(super) calls: Arc<AtomicUsize>,
    pub(super) created_futures: Arc<AtomicUsize>,
}

impl FaultyPort {
    pub(super) fn handle(
        inner: Arc<InMemoryPublisherProofPortSubstitute>,
        behavior: FaultyPortBehavior,
    ) -> PublisherProofPortHandle {
        Arc::new(Self {
            inner,
            behavior,
            calls: Arc::new(AtomicUsize::new(0)),
            created_futures: Arc::new(AtomicUsize::new(0)),
        })
    }
}

fn synthetic_verdict(
    decoded: PublisherProofEvidenceView,
    params: PublisherProofPortParams,
    tamper_name: bool,
    oversize_window: bool,
    nonce: u8,
) -> Result<PublisherProofVerdictProduct, PublisherProofError> {
    let window = if oversize_window {
        params
            .plan_params
            .max_proof_validity_window_seconds()
            .saturating_add(10)
    } else {
        params.plan_params.max_proof_validity_window_seconds()
    };
    let digest = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([nonce; MERKLE_ROOT_BYTE_LENGTH]),
    });
    match decoded {
        PublisherProofEvidenceView::SigstoreProvenance(view) => {
            let form = PublisherProofVerdictFormDescriptor::Provenance {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
                transparency_policy: view.transparency_policy,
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
                    package_name: if tamper_name {
                        "tampered-name".to_owned()
                    } else {
                        view.package_name
                    },
                    claim_set_root: view.target_version_range_digest,
                    covered_version_count: 1,
                    upstream_attestation_presence: view.upstream_attestation_presence,
                    verified_repository_uri: view.repository_uri,
                    sigstore_bundle_digest: digest,
                    verified_at_unix_seconds: view.presented_at_unix_seconds,
                    expires_at_unix_seconds: view.presented_at_unix_seconds.saturating_add(window),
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
            let form = PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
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
                        package_name: if tamper_name {
                            "tampered-name".to_owned()
                        } else {
                            view.package_name
                        },
                        claim_set_root: view.target_version_range_digest,
                        covered_version_count: 1,
                        upstream_attestation_presence: view.upstream_attestation_presence,
                        maintainer_verification_digest: digest,
                        verified_at_unix_seconds: view.presented_at_unix_seconds,
                        expires_at_unix_seconds: view
                            .presented_at_unix_seconds
                            .saturating_add(window),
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

impl IPublisherProofPort for FaultyPort {
    fn verify_proof<'a>(
        &'a self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a> {
        let created_index = self.created_futures.fetch_add(1, Ordering::Relaxed);
        let inner = Arc::clone(&self.inner);
        let behavior = self.behavior.clone();
        let calls = Arc::clone(&self.calls);
        let member_id = inner.identifier();
        Box::pin(async move {
            let call_index = calls.fetch_add(1, Ordering::Relaxed);
            match behavior {
                FaultyPortBehavior::AlwaysReject(disposition) => {
                    Err(PublisherProofError::from_member_source(
                        PublisherProofMemberSourceErrorParams {
                            disposition,
                            member_identifier: member_id,
                            source: Box::new(FaultyMemberError("always_rejected".to_owned())),
                        },
                    ))
                }
                FaultyPortBehavior::RejectOnSecondCall(disposition) => {
                    if call_index == 1 {
                        return Err(PublisherProofError::from_member_source(
                            PublisherProofMemberSourceErrorParams {
                                disposition,
                                member_identifier: member_id,
                                source: Box::new(FaultyMemberError(
                                    "second_call_failed".to_owned(),
                                )),
                            },
                        ));
                    }
                    inner.verify_proof(params, payload).await
                }
                FaultyPortBehavior::CorruptVerdict => {
                    Ok(build_publisher_proof_verdict_product_from_bytes(
                        payload.evidence.form_descriptor().emitted_verdict_form(),
                        vec![0xFF_u8; 4],
                    ))
                }
                FaultyPortBehavior::TamperedPackageName => {
                    let decoded = payload
                        .evidence
                        .decode_receipt(PublisherProofEvidenceReceiptParams {
                            accepted_form: payload.evidence.form_descriptor(),
                        })
                        .map_err(|err| {
                            PublisherProofError::from_refusal_detail(
                                PublisherProofRefusalErrorParams {
                                    disposition: PublisherProofDisposition::ValueRefusal,
                                    member_identifier: Some(member_id),
                                    detail: PublisherProofRefusalDetail::Declaration(err),
                                },
                            )
                        })?;
                    synthetic_verdict(decoded, params, true, false, 0x33)
                }
                FaultyPortBehavior::OversizedWindow => {
                    let decoded = payload
                        .evidence
                        .decode_receipt(PublisherProofEvidenceReceiptParams {
                            accepted_form: payload.evidence.form_descriptor(),
                        })
                        .map_err(|err| {
                            PublisherProofError::from_refusal_detail(
                                PublisherProofRefusalErrorParams {
                                    disposition: PublisherProofDisposition::ValueRefusal,
                                    member_identifier: Some(member_id),
                                    detail: PublisherProofRefusalDetail::Declaration(err),
                                },
                            )
                        })?;
                    synthetic_verdict(decoded, params, false, true, 0x33)
                }
                FaultyPortBehavior::NonDeterministicRepeat => {
                    let decoded = payload
                        .evidence
                        .decode_receipt(PublisherProofEvidenceReceiptParams {
                            accepted_form: payload.evidence.form_descriptor(),
                        })
                        .map_err(|err| {
                            PublisherProofError::from_refusal_detail(
                                PublisherProofRefusalErrorParams {
                                    disposition: PublisherProofDisposition::ValueRefusal,
                                    member_identifier: Some(member_id),
                                    detail: PublisherProofRefusalDetail::Declaration(err),
                                },
                            )
                        })?;
                    let nonce = if call_index == 0 { 0x11_u8 } else { 0x22_u8 };
                    synthetic_verdict(decoded, params, false, false, nonce)
                }
                FaultyPortBehavior::LeakDiagnosticText(leaked) => {
                    Err(PublisherProofError::from_member_source(
                        PublisherProofMemberSourceErrorParams {
                            disposition: PublisherProofDisposition::ValueRefusal,
                            member_identifier: member_id,
                            source: Box::new(FaultyMemberError(leaked)),
                        },
                    ))
                }
                FaultyPortBehavior::LeakOnPurposeMismatch(leaked) => {
                    if params.plan_params.proof_purpose()
                        != payload.evidence.form_descriptor().purpose()
                    {
                        return Err(PublisherProofError::from_member_source(
                            PublisherProofMemberSourceErrorParams {
                                disposition: PublisherProofDisposition::ValueRefusal,
                                member_identifier: member_id,
                                source: Box::new(FaultyMemberError(leaked)),
                            },
                        ));
                    }
                    inner.verify_proof(params, payload).await
                }
                FaultyPortBehavior::FailOpenOnAll => {
                    let form = payload.evidence.form_descriptor().emitted_verdict_form();
                    Ok(build_publisher_proof_verdict_product(
                        crate::declaration::PublisherProofVerdictConstructorParamsOverrides {
                            form_descriptor: Some(form),
                            view: None,
                        },
                    ))
                }
                FaultyPortBehavior::WrongRefusalDisposition(disposition) => {
                    match inner.verify_proof(params, payload).await {
                        Ok(verdict) => Ok(verdict),
                        Err(_) => Err(PublisherProofError::from_member_source(
                            PublisherProofMemberSourceErrorParams {
                                disposition,
                                member_identifier: member_id,
                                source: Box::new(FaultyMemberError("wrong_disposition".to_owned())),
                            },
                        )),
                    }
                }
                FaultyPortBehavior::OuterEdgeWithoutMemberSource(disposition) => Err(
                    PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                        disposition,
                        member_identifier: Some(member_id),
                        detail: PublisherProofRefusalDetail::LiveLeaseConflict,
                    }),
                ),
                FaultyPortBehavior::FailAfterFirstDrop => {
                    if created_index > call_index {
                        return Err(PublisherProofError::from_member_source(
                            PublisherProofMemberSourceErrorParams {
                                disposition: PublisherProofDisposition::PreEffectFailure,
                                member_identifier: member_id,
                                source: Box::new(FaultyMemberError("broken_after_drop".to_owned())),
                            },
                        ));
                    }
                    inner.verify_proof(params, payload).await
                }
            }
        })
    }
}

pub(super) fn valid_evidence_for(
    identifier: PublisherProofIdentifier,
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
) -> PublisherProofEvidenceProduct {
    build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
        form_descriptor: Some(evidence_form_for(identifier, purpose, principal_form)),
        view: None,
    })
}
