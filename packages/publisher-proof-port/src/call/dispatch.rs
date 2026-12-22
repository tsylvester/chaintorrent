//! Secret-free `Debug` implementations and sole `publisher-proof-port` family entrypoint [`call_publisher_proof`] for [`super`].

use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    PublisherProofAcceptedForms, PublisherProofCompositionRefusal,
    admit_publisher_proof_composition,
};
use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofDeclarationError,
    PublisherProofMemberDeclaration,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail,
    PublisherProofRefusalErrorParams,
};
use crate::port::{PublisherProofPortParams, PublisherProofPortPayload};

use super::interface::{
    CallPublisherProofFn, PublisherProofCallDeps, PublisherProofCallFuture,
    PublisherProofCallParams, PublisherProofCallPayload, PublisherProofPortHandle,
    PublisherProofRegisteredMember,
};
use super::telemetry::{HexBytes, emit_error_or_refusal_event, emit_success_event};

impl Debug for PublisherProofRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherProofRegisteredMember")
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IPublisherProofPort>")
            .finish()
    }
}

impl Debug for PublisherProofCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherProofCallPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("evidence", &self.evidence)
            .finish()
    }
}

fn map_acceptance_refusal(
    params: PublisherProofCallParams,
    declaration: &PublisherProofMemberDeclaration,
    refusal: PublisherProofCompositionRefusal,
) -> PublisherProofError {
    match refusal {
        PublisherProofCompositionRefusal::MemberBelowMinimumStrength {
            member,
            member_proof_class,
            minimum_proof_class,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(member),
            detail: PublisherProofRefusalDetail::InsufficientProofStrength {
                minimum_proof_class,
                presented_proof_class: member_proof_class,
            },
        }),
        PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
            member,
            provenance_availability,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(member),
            detail: PublisherProofRefusalDetail::ProvenanceRequired {
                availability: provenance_availability,
                presented_identifier: member,
            },
        }),
        PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit {
            member,
            requested_seconds,
            member_max_seconds,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(member),
            detail: PublisherProofRefusalDetail::Declaration(
                PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                    actual_seconds: requested_seconds,
                    min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                    max_seconds: member_max_seconds,
                },
            ),
        }),
        PublisherProofCompositionRefusal::EvidenceProofClassMismatch {
            slot: _,
            member,
            expected_proof_class,
            actual_proof_class,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(member),
            detail: PublisherProofRefusalDetail::Declaration(
                PublisherProofDeclarationError::ProofClassMismatch {
                    expected_class: expected_proof_class,
                    actual_class: actual_proof_class,
                },
            ),
        }),
        PublisherProofCompositionRefusal::EvidencePurposeMismatch {
            slot: _,
            expected_purpose,
            actual_purpose: _,
            expected_authority_posture,
            actual_authority_posture,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(params.identifier),
            detail: PublisherProofRefusalDetail::AuthorityPostureMismatch {
                purpose: expected_purpose,
                expected_posture: expected_authority_posture,
                actual_posture: actual_authority_posture,
            },
        }),
        PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch {
            slot: _,
            expected_principal_form,
            actual_principal_form,
        } => PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(params.identifier),
            detail: PublisherProofRefusalDetail::Declaration(
                PublisherProofDeclarationError::PrincipalFormMismatch {
                    expected_form: expected_principal_form,
                    actual_form: actual_principal_form,
                },
            ),
        }),
        PublisherProofCompositionRefusal::UndeclaredEvidenceForm {
            slot,
            member,
            evidence_form,
        } => {
            let detail = match declaration.accepted_evidence_forms().iter().next().copied() {
                Some(expected_form) => PublisherProofRefusalDetail::ReceiptFormRefusal {
                    expected_slot: slot,
                    expected_form,
                    actual_form: evidence_form,
                },
                None => PublisherProofRefusalDetail::Declaration(
                    PublisherProofDeclarationError::EmptyDeclaredFormSet,
                ),
            };
            PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                disposition: PublisherProofDisposition::ValueRefusal,
                member_identifier: Some(member),
                detail,
            })
        }
    }
}

fn prepare_dispatch(
    deps: &PublisherProofCallDeps,
    params: PublisherProofCallParams,
    payload: &PublisherProofCallPayload,
) -> Result<(PublisherProofPortHandle, PublisherProofAcceptedForms), PublisherProofError> {
    let Some(registered) = deps.members.get(&params.identifier) else {
        let error = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: None,
            detail: PublisherProofRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            },
        });
        emit_error_or_refusal_event(&error);
        return Err(error);
    };

    if registered.declaration.identifier() != params.identifier {
        let error = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(params.identifier),
            detail: PublisherProofRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            },
        });
        emit_error_or_refusal_event(&error);
        return Err(error);
    }

    let accepted = admit_publisher_proof_composition(
        &PublisherProofAcceptanceDeps {},
        PublisherProofAcceptanceParams {
            declaration: registered.declaration.clone(),
            plan_params: params.plan_params,
        },
        PublisherProofAcceptancePayload {
            evidence_form: payload.evidence.form_descriptor(),
        },
    )
    .map_err(|refusal| {
        let error = map_acceptance_refusal(params, &registered.declaration, refusal);
        emit_error_or_refusal_event(&error);
        error
    })?;

    Ok((Arc::clone(&registered.port), accepted))
}

/// Sole production family call entrypoint into `publisher-proof-port` over [`PublisherProofCallDeps`], enforcing pre-dispatch acceptance via [`admit_publisher_proof_composition`], verifying the emitted verdict form descriptor, propagating member errors with opaque sources intact, and emitting secret-free `tracing` telemetry (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-VERIFIED-VERDICT-RETURNED, BRANCH-CALL-DEBUG-SECRET-FREE
/// // Contract: call_publisher_proof refuses unselected identifiers fail-closed, dispatches accepted Provenance evidence through the registered port returning PublisherProofVerdictProduct directly, and renders secret-free Debug output.
/// // Arrange: an ExampleProvenancePort registered in PublisherProofCallDeps alongside an empty PublisherProofCallDeps, ExplicitPublishing plan parameters, and SigstoreProvenance evidence carrying a sentinel OAuth token.
/// // Act: inspect secret-free Debug on PublisherProofRegisteredMember and PublisherProofCallPayload, invoke call_publisher_proof on the empty deps and on the registered deps, and poll both Send futures.
/// // Assert: Debug omits the sentinel token and renders "<dyn IPublisherProofPort>", empty deps returns ValueRefusal UnselectedIdentifier, and registered deps returns Ok(PublisherProofVerdictProduct) matching the Provenance verdict form.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, UpstreamAttestationPresence,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use publisher_proof_port::call::{
///     PublisherProofCallDeps, PublisherProofCallParams, PublisherProofCallPayload,
///     PublisherProofRegisteredMember, call_publisher_proof,
/// };
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
///     PublisherProofEvidenceConstructorParams, PublisherProofEvidenceFormDescriptor,
///     PublisherProofEvidenceProduct, PublisherProofEvidenceReceiptParams,
///     PublisherProofEvidenceView, PublisherProofFinalityMode, PublisherProofIdentifier,
///     PublisherProofMemberDeclaration, PublisherProofMemberDeclarationConstructorParams,
///     PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
///     PublisherProofVerdictConstructorParams, PublisherProofVerdictFormDescriptor,
///     PublisherProofVerdictProduct, PublisherProofVerdictView, SigstoreProvenanceEvidenceView,
///     SigstoreTransparencyPolicy, VerifiedProvenanceVerdictView,
/// };
/// use publisher_proof_port::error::{
///     PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail,
///     PublisherProofRefusalErrorParams,
/// };
/// use publisher_proof_port::port::{
///     IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
///     PublisherProofPortPayload,
/// };
///
/// struct ExampleProvenancePort;
///
/// impl IPublisherProofPort for ExampleProvenancePort {
///     fn verify_proof<'a>(
///         &'a self,
///         params: PublisherProofPortParams,
///         payload: PublisherProofPortPayload,
///     ) -> PublisherProofPortFuture<'a> {
///         Box::pin(async move {
///             let form = payload.evidence.form_descriptor();
///             let decoded = payload
///                 .evidence
///                 .decode_receipt(PublisherProofEvidenceReceiptParams {
///                     accepted_form: form,
///                 })
///                 .map_err(|err| {
///                     PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                         disposition: PublisherProofDisposition::ValueRefusal,
///                         member_identifier: Some(PublisherProofIdentifier::Provenance),
///                         detail: PublisherProofRefusalDetail::Declaration(err),
///                     })
///                 })?;
///             let PublisherProofEvidenceView::SigstoreProvenance(view) = decoded else {
///                 return Err(PublisherProofError::from_refusal_detail(
///                     PublisherProofRefusalErrorParams {
///                         disposition: PublisherProofDisposition::ValueRefusal,
///                         member_identifier: Some(PublisherProofIdentifier::Provenance),
///                         detail: PublisherProofRefusalDetail::ProvenanceRequired {
///                             availability: params.plan_params.provenance_availability(),
///                             presented_identifier: PublisherProofIdentifier::MaintainerOauth,
///                         },
///                     },
///                 ));
///             };
///             let bundle_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///                 bytes: [0x77_u8; MERKLE_ROOT_BYTE_LENGTH],
///             })
///             .map_err(|err| {
///                 PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                     disposition: PublisherProofDisposition::ValueRefusal,
///                     member_identifier: Some(PublisherProofIdentifier::Provenance),
///                     detail: PublisherProofRefusalDetail::Declaration(
///                         publisher_proof_port::declaration::PublisherProofDeclarationError::MerkleCommitment(err),
///                     ),
///                 })
///             })?;
///             let verified_at = view.presented_at_unix_seconds;
///             let expires_at = verified_at
///                 .saturating_add(params.plan_params.max_proof_validity_window_seconds());
///             PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
///                 form_descriptor: form.emitted_verdict_form(),
///                 view: PublisherProofVerdictView::Provenance(VerifiedProvenanceVerdictView {
///                     purpose: view.purpose,
///                     transparency_policy: view.transparency_policy,
///                     authority_posture: params.plan_params.authority_posture(),
///                     proof_class: ClaimProofClassIdentifier::Provenance,
///                     claimant_principal: view.claimant_principal,
///                     package_namespace: view.package_namespace,
///                     package_name: view.package_name,
///                     claim_set_root: view.target_version_range_digest,
///                     covered_version_count: 1,
///                     upstream_attestation_presence: view.upstream_attestation_presence,
///                     verified_repository_uri: view.repository_uri,
///                     sigstore_bundle_digest: bundle_digest,
///                     verified_at_unix_seconds: verified_at,
///                     expires_at_unix_seconds: expires_at,
///                 }),
///             })
///             .map_err(|err| {
///                 PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                     disposition: PublisherProofDisposition::ValueRefusal,
///                     member_identifier: Some(PublisherProofIdentifier::Provenance),
///                     detail: PublisherProofRefusalDetail::Declaration(err),
///                 })
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let evidence_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
/// };
/// let verdict_form = evidence_form.emitted_verdict_form();
/// let declaration = PublisherProofMemberDeclaration::try_new(
///     PublisherProofMemberDeclarationConstructorParams {
///         identifier: PublisherProofIdentifier::Provenance,
///         accepted_evidence_forms: BTreeSet::from([evidence_form]),
///         emitted_verdict_forms: BTreeSet::from([verdict_form]),
///         finality_mode: PublisherProofFinalityMode::NonIrreversible,
///         crash_repetition_policy: PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry,
///         performs_irreversible_side_effect: false,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///         has_inner_family_selections: false,
///         max_supported_validity_window_seconds: 3_600,
///     },
/// )?;
/// let registered = PublisherProofRegisteredMember {
///     declaration,
///     port: Arc::new(ExampleProvenancePort),
/// };
/// let member_debug = format!("{registered:?}");
/// let deps = PublisherProofCallDeps {
///     members: BTreeMap::from([(PublisherProofIdentifier::Provenance, registered)]),
/// };
/// let empty_deps = PublisherProofCallDeps {
///     members: BTreeMap::new(),
/// };
/// let params = PublisherProofCallParams {
///     identifier: PublisherProofIdentifier::Provenance,
///     plan_params: PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::ExplicitPublishing,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         provenance_availability: PackageProvenanceAvailability::Available,
///         minimum_proof_class: ClaimProofClassIdentifier::Provenance,
///         max_proof_validity_window_seconds: 3_600,
///     })?,
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let range_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let token = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 25,
///     },
///     secret_bytes: b"SECRET_CALL_DOC_SENTINEL1".to_vec(),
/// })?;
/// let evidence = PublisherProofEvidenceProduct::try_new(PublisherProofEvidenceConstructorParams {
///     form_descriptor: evidence_form,
///     view: PublisherProofEvidenceView::SigstoreProvenance(SigstoreProvenanceEvidenceView {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///         claimant_principal: principal,
///         package_namespace: "npm".to_owned(),
///         package_name: "@chaintorrent/example".to_owned(),
///         target_version_range_digest: range_digest,
///         upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///         sigstore_signature_scheme: SignatureSchemeId::EcdsaP256,
///         sigstore_bundle_bytes: vec![0xA5_u8; 32],
///         repository_uri: "https://github.com/chaintorrent/example".to_owned(),
///         github_oauth_token: token,
///         presented_at_unix_seconds: 1_700_000_100,
///     }),
/// })?;
/// let payload = PublisherProofCallPayload {
///     idempotency_key,
///     evidence,
/// };
/// let payload_debug = format!("{payload:?}");
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut missing_fut = call_publisher_proof(&empty_deps, params, payload.clone());
/// let missing_res = match missing_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("missing-member future unexpectedly returned Pending"),
/// };
/// let mut ok_fut = call_publisher_proof(&deps, params, payload);
/// let verdict = match ok_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert!(member_debug.contains("<dyn IPublisherProofPort>"));
/// assert!(!payload_debug.contains("SECRET_CALL_DOC_SENTINEL1"));
/// assert_eq!(
///     missing_res,
///     Err(PublisherProofError::from_refusal_detail(
///         PublisherProofRefusalErrorParams {
///             disposition: PublisherProofDisposition::ValueRefusal,
///             member_identifier: None,
///             detail: PublisherProofRefusalDetail::UnselectedIdentifier {
///                 identifier: PublisherProofIdentifier::Provenance,
///             },
///         }
///     ))
/// );
/// assert_eq!(verdict.form_descriptor(), verdict_form);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_publisher_proof<'a>(
    deps: &'a PublisherProofCallDeps,
    params: PublisherProofCallParams,
    payload: PublisherProofCallPayload,
) -> PublisherProofCallFuture<'a> {
    Box::pin(async move {
        let span = tracing::info_span!(
            "publisher_proof.call",
            correlation_id = %HexBytes(payload.idempotency_key.correlation_id()),
            stage_identity_digest = %HexBytes(payload.idempotency_key.stage_identity_digest()),
            scope_kind = payload.idempotency_key.execution_scope_kind().name(),
            issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
            member_identifier = params.identifier.name(),
            evidence_form = payload.evidence.form_descriptor().variant_name(),
            proof_purpose = params.plan_params.proof_purpose().name(),
            authority_posture = params.plan_params.authority_posture().name(),
        );

        let (port, accepted) = span.in_scope(|| prepare_dispatch(deps, params, &payload))?;

        let port_outcome = port
            .verify_proof(
                PublisherProofPortParams {
                    plan_params: params.plan_params,
                },
                PublisherProofPortPayload {
                    idempotency_key: payload.idempotency_key,
                    evidence: payload.evidence,
                },
            )
            .await;

        span.in_scope(|| match port_outcome {
            Err(error) => {
                emit_error_or_refusal_event(&error);
                Err(error)
            }
            Ok(verdict) => {
                let actual_form = verdict.form_descriptor();
                if actual_form != accepted.verdict_form {
                    let error = PublisherProofError::from_refusal_detail(
                        PublisherProofRefusalErrorParams {
                            disposition: PublisherProofDisposition::ValueRefusal,
                            member_identifier: Some(params.identifier),
                            detail: PublisherProofRefusalDetail::EmittedVerdictFormMismatch {
                                expected_form: accepted.verdict_form,
                                actual_form,
                            },
                        },
                    );
                    emit_error_or_refusal_event(&error);
                    return Err(error);
                }
                emit_success_event(params.identifier, accepted.evidence_form, actual_form);
                Ok(verdict)
            }
        })
    })
}

const _: CallPublisherProofFn = call_publisher_proof;
