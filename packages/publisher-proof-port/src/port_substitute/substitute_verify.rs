//! [`IPublisherProofPort`] implementation for [`InMemoryPublisherProofPortSubstitute`], including acceptance gating, outer-edge modes, revocations, and deterministic verdict synthesis.

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    PublisherProofAcceptedForms, PublisherProofCompositionRefusal,
    admit_publisher_proof_composition,
};
use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofDeclarationError,
    PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofMemberDeclaration, PublisherProofPurpose, PublisherProofVerdictConstructorParams,
    PublisherProofVerdictProduct, PublisherProofVerdictView, VerifiedMaintainerOauthVerdictView,
    VerifiedProvenanceVerdictView,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
    PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
};
use crate::port::{
    IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
    PublisherProofPortPayload, PublisherProofPortReturn,
};

use super::interface::{
    InMemoryPublisherProofPortSubstitute, MAX_RECORDED_INVOCATIONS,
    MAX_SUBSTITUTE_TIMESTAMP_SECONDS, PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY,
    PUBLISHER_PROOF_SUBSTITUTE_MAINTAINER_VERDICT_CUSTOMIZATION, PublisherProofPackageKey,
    PublisherProofPrincipalAuthorityKey, PublisherProofRecordedInvocation,
    PublisherProofSubstituteError, PublisherProofSubstituteMemberError,
    PublisherProofSubstituteOutcomeKind, PublisherProofSubstituteServiceMode,
    PublisherProofSubstituteState,
};

fn map_acceptance_refusal(
    declaration: &PublisherProofMemberDeclaration,
    refusal: PublisherProofCompositionRefusal,
) -> PublisherProofError {
    let member_identifier = Some(declaration.identifier());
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
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier,
        detail,
    })
}

fn member_source_error(
    disposition: PublisherProofDisposition,
    member_identifier: PublisherProofIdentifier,
    source: PublisherProofSubstituteMemberError,
) -> PublisherProofError {
    PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
        disposition,
        member_identifier,
        source: Box::new(source),
    })
}

fn declaration_refusal(
    member_identifier: PublisherProofIdentifier,
    err: PublisherProofDeclarationError,
) -> PublisherProofError {
    PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(member_identifier),
        detail: PublisherProofRefusalDetail::Declaration(err),
    })
}

fn map_substitute_helper_error(
    member_identifier: PublisherProofIdentifier,
    err: PublisherProofSubstituteError,
) -> PublisherProofError {
    let decl_err = match err {
        PublisherProofSubstituteError::SecretWrapper(e) => {
            PublisherProofDeclarationError::SecretWrapper(e)
        }
        PublisherProofSubstituteError::MerkleCommitment(e) => {
            PublisherProofDeclarationError::MerkleCommitment(e)
        }
        PublisherProofSubstituteError::InvalidOAuthTokenSecretForm { actual_form } => {
            PublisherProofDeclarationError::InvalidOAuthTokenSecretForm { actual_form }
        }
        PublisherProofSubstituteError::OAuthTokenLengthOutOfBounds {
            actual_bytes,
            min_bytes,
            max_bytes,
        } => PublisherProofDeclarationError::OAuthTokenLengthOutOfBounds {
            actual_bytes,
            min_bytes,
            max_bytes,
        },
        PublisherProofSubstituteError::EmptySigstoreBundleBytes
        | PublisherProofSubstituteError::SigstoreBundleLengthExceedsMaximum { .. }
        | PublisherProofSubstituteError::InvalidFixedTimestamp { .. }
        | PublisherProofSubstituteError::ValidityWindowOutOfBounds { .. }
        | PublisherProofSubstituteError::InvalidRepositoryUri { .. }
        | PublisherProofSubstituteError::InvalidPackageNamespace { .. }
        | PublisherProofSubstituteError::InvalidPackageName { .. }
        | PublisherProofSubstituteError::CoveredVersionCountOutOfBounds { .. }
        | PublisherProofSubstituteError::StateLockPoisoned => {
            PublisherProofDeclarationError::EmptyProductEncoding
        }
    };
    declaration_refusal(member_identifier, decl_err)
}

fn record_invocation(
    state: &mut PublisherProofSubstituteState,
    params: PublisherProofPortParams,
    payload: &PublisherProofPortPayload,
    outcome_kind: PublisherProofSubstituteOutcomeKind,
) {
    state.total_invocations = state.total_invocations.saturating_add(1);
    if state.recorded_invocations.len() < MAX_RECORDED_INVOCATIONS {
        state
            .recorded_invocations
            .push(PublisherProofRecordedInvocation {
                idempotency_key: payload.idempotency_key,
                evidence_form: payload.evidence.form_descriptor(),
                proof_purpose: params.plan_params.proof_purpose(),
                authority_posture: params.plan_params.authority_posture(),
                outcome_kind,
            });
    }
}

fn derive_maintainer_verification_digest(
    package_namespace: &str,
    package_name: &str,
    target_version_range_digest: CtMerkle512Root,
    purpose: PublisherProofPurpose,
    upstream_attestation_presence: UpstreamAttestationPresence,
) -> Result<CtMerkle512Root, PublisherProofDeclarationError> {
    let ns_bytes = package_namespace.as_bytes();
    let name_bytes = package_name.as_bytes();
    let ns_len = u32::try_from(ns_bytes.len())
        .map_err(|_| PublisherProofDeclarationError::EncodingLengthOverflow)?;
    let name_len = u32::try_from(name_bytes.len())
        .map_err(|_| PublisherProofDeclarationError::EncodingLengthOverflow)?;
    let presence_code = match upstream_attestation_presence {
        UpstreamAttestationPresence::RecordedAbsence => 1_u8,
        UpstreamAttestationPresence::SignedSourceStatement => 2_u8,
    };

    let mut transcript = Vec::new();
    transcript.extend_from_slice(&ns_len.to_be_bytes());
    transcript.extend_from_slice(ns_bytes);
    transcript.extend_from_slice(&name_len.to_be_bytes());
    transcript.extend_from_slice(name_bytes);
    transcript.extend_from_slice(target_version_range_digest.as_bytes());
    transcript.push(purpose.wire_code());
    transcript.push(presence_code);

    let domain_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: PUBLISHER_PROOF_SUBSTITUTE_MAINTAINER_VERDICT_CUSTOMIZATION.len(),
        },
        secret_bytes: PUBLISHER_PROOF_SUBSTITUTE_MAINTAINER_VERDICT_CUSTOMIZATION.to_vec(),
    })
    .map_err(PublisherProofDeclarationError::SecretWrapper)?;
    let digest = domain_wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY,
            customization: PUBLISHER_PROOF_SUBSTITUTE_MAINTAINER_VERDICT_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(PublisherProofDeclarationError::SecretWrapper)?;
    CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: digest.bytes,
    })
    .map_err(PublisherProofDeclarationError::MerkleCommitment)
}

fn compute_verdict_timestamps(
    state: &PublisherProofSubstituteState,
    accepted: PublisherProofAcceptedForms,
    presented_at_unix_seconds: u64,
) -> Result<(u64, u64), PublisherProofDeclarationError> {
    let effective_window = state
        .verdict_validity_window_seconds
        .unwrap_or(accepted.effective_max_proof_validity_window_seconds)
        .min(accepted.effective_max_proof_validity_window_seconds);
    let verified_at = state
        .fixed_verified_at_unix_seconds
        .unwrap_or_else(|| presented_at_unix_seconds.min(MAX_SUBSTITUTE_TIMESTAMP_SECONDS));
    let Some(expires_at) = verified_at.checked_add(effective_window) else {
        return Err(
            PublisherProofDeclarationError::InvalidVerdictValidityWindow {
                verified_at_unix_seconds: verified_at,
                expires_at_unix_seconds: verified_at,
            },
        );
    };
    Ok((verified_at, expires_at))
}

fn resolve_claim_set_and_count(
    state: &PublisherProofSubstituteState,
    package_key: &PublisherProofPackageKey,
    target_version_range_digest: CtMerkle512Root,
    purpose: PublisherProofPurpose,
) -> (CtMerkle512Root, u32) {
    let override_entry = state.package_claim_set_overrides.get(package_key);
    let claim_set_root = override_entry.map_or(target_version_range_digest, |ov| ov.claim_set_root);
    let covered_version_count = match purpose {
        PublisherProofPurpose::ExplicitPublishing => 1_u32,
        PublisherProofPurpose::EscrowClaim => {
            override_entry.map_or(1_u32, |ov| ov.escrow_covered_version_count)
        }
    };
    (claim_set_root, covered_version_count)
}

fn evaluate_healthy_evidence(
    state: &PublisherProofSubstituteState,
    member_id: PublisherProofIdentifier,
    accepted: PublisherProofAcceptedForms,
    decoded: PublisherProofEvidenceView,
) -> PublisherProofPortReturn {
    match decoded {
        PublisherProofEvidenceView::SigstoreProvenance(view) => {
            let token_digest =
                InMemoryPublisherProofPortSubstitute::oauth_token_digest(&view.github_oauth_token)
                    .map_err(|err| map_substitute_helper_error(member_id, err))?;
            if state.revoked_oauth_token_digests.contains(&token_digest) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::OAuthTokenRevoked,
                ));
            }
            if state.revoked_repository_uris.contains(&view.repository_uri) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::RepositoryRevoked,
                ));
            }
            let bundle_digest = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(
                &view.sigstore_bundle_bytes,
            )
            .map_err(|err| map_substitute_helper_error(member_id, err))?;
            if state
                .revoked_sigstore_bundle_digests
                .contains(&bundle_digest)
            {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::ForgedOrRevokedSigstoreBundle,
                ));
            }
            if state.revoked_principals.contains(&view.claimant_principal) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::ClaimantPrincipalRevoked,
                ));
            }
            let package_key = PublisherProofPackageKey {
                package_namespace: view.package_namespace.clone(),
                package_name: view.package_name.clone(),
            };
            let authority_key = PublisherProofPrincipalAuthorityKey {
                package: package_key.clone(),
                claimant_principal: view.claimant_principal.clone(),
            };
            if state.revoked_packages.contains(&package_key)
                || state.revoked_principal_authorities.contains(&authority_key)
            {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::PublisherAuthorityRevoked,
                ));
            }

            let (verified_at, expires_at) =
                compute_verdict_timestamps(state, accepted, view.presented_at_unix_seconds)
                    .map_err(|err| declaration_refusal(member_id, err))?;
            let (claim_set_root, covered_version_count) = resolve_claim_set_and_count(
                state,
                &package_key,
                view.target_version_range_digest,
                view.purpose,
            );
            PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                form_descriptor: accepted.verdict_form,
                view: PublisherProofVerdictView::Provenance(VerifiedProvenanceVerdictView {
                    purpose: view.purpose,
                    transparency_policy: view.transparency_policy,
                    authority_posture: view.purpose.required_authority_posture(),
                    proof_class: ClaimProofClassIdentifier::Provenance,
                    claimant_principal: view.claimant_principal,
                    package_namespace: view.package_namespace,
                    package_name: view.package_name,
                    claim_set_root,
                    covered_version_count,
                    upstream_attestation_presence: view.upstream_attestation_presence,
                    verified_repository_uri: view.repository_uri,
                    sigstore_bundle_digest: bundle_digest,
                    verified_at_unix_seconds: verified_at,
                    expires_at_unix_seconds: expires_at,
                }),
            })
            .map_err(|err| declaration_refusal(member_id, err))
        }
        PublisherProofEvidenceView::MaintainerOauth(view) => {
            let package_key = PublisherProofPackageKey {
                package_namespace: view.package_namespace.clone(),
                package_name: view.package_name.clone(),
            };
            if state.provenance_available_packages.contains(&package_key) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::UpstreamProvenancePrecedenceRequired,
                ));
            }
            let token_digest = InMemoryPublisherProofPortSubstitute::oauth_token_digest(
                &view.maintainer_oauth_token,
            )
            .map_err(|err| map_substitute_helper_error(member_id, err))?;
            if state.revoked_oauth_token_digests.contains(&token_digest) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::OAuthTokenRevoked,
                ));
            }
            if state.revoked_principals.contains(&view.claimant_principal) {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::ClaimantPrincipalRevoked,
                ));
            }
            let authority_key = PublisherProofPrincipalAuthorityKey {
                package: package_key.clone(),
                claimant_principal: view.claimant_principal.clone(),
            };
            if state.revoked_packages.contains(&package_key)
                || state.revoked_principal_authorities.contains(&authority_key)
            {
                return Err(member_source_error(
                    PublisherProofDisposition::ValueRefusal,
                    member_id,
                    PublisherProofSubstituteMemberError::PublisherAuthorityRevoked,
                ));
            }

            let maintainer_verification_digest = derive_maintainer_verification_digest(
                &view.package_namespace,
                &view.package_name,
                view.target_version_range_digest,
                view.purpose,
                view.upstream_attestation_presence,
            )
            .map_err(|err| declaration_refusal(member_id, err))?;
            let (verified_at, expires_at) =
                compute_verdict_timestamps(state, accepted, view.presented_at_unix_seconds)
                    .map_err(|err| declaration_refusal(member_id, err))?;
            let (claim_set_root, covered_version_count) = resolve_claim_set_and_count(
                state,
                &package_key,
                view.target_version_range_digest,
                view.purpose,
            );
            PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                form_descriptor: accepted.verdict_form,
                view: PublisherProofVerdictView::MaintainerOauth(
                    VerifiedMaintainerOauthVerdictView {
                        purpose: view.purpose,
                        authority_posture: view.purpose.required_authority_posture(),
                        proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                        claimant_principal: view.claimant_principal,
                        package_namespace: view.package_namespace,
                        package_name: view.package_name,
                        claim_set_root,
                        covered_version_count,
                        upstream_attestation_presence: view.upstream_attestation_presence,
                        maintainer_verification_digest,
                        verified_at_unix_seconds: verified_at,
                        expires_at_unix_seconds: expires_at,
                    },
                ),
            })
            .map_err(|err| declaration_refusal(member_id, err))
        }
    }
}

impl InMemoryPublisherProofPortSubstitute {
    fn verify_proof_sync(
        &self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortReturn {
        let member_id = self.declaration.identifier();
        let accepted = match admit_publisher_proof_composition(
            &PublisherProofAcceptanceDeps {},
            PublisherProofAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            PublisherProofAcceptancePayload {
                evidence_form: payload.evidence.form_descriptor(),
            },
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                if let Ok(mut state) = self.state.lock() {
                    record_invocation(
                        &mut state,
                        params,
                        &payload,
                        PublisherProofSubstituteOutcomeKind::ValueRefused,
                    );
                }
                return Err(map_acceptance_refusal(&self.declaration, refusal));
            }
        };

        let Ok(mut state) = self.state.lock() else {
            return Err(member_source_error(
                PublisherProofDisposition::PreEffectFailure,
                member_id,
                PublisherProofSubstituteMemberError::StateLockPoisoned,
            ));
        };

        let outer_edge = match state.service_mode {
            PublisherProofSubstituteServiceMode::Healthy => None,
            PublisherProofSubstituteServiceMode::UpstreamUnavailable => Some((
                PublisherProofSubstituteOutcomeKind::PreEffectFailed,
                PublisherProofDisposition::PreEffectFailure,
                PublisherProofSubstituteMemberError::UpstreamServiceUnavailable,
            )),
            PublisherProofSubstituteServiceMode::DeadlineExceeded => Some((
                PublisherProofSubstituteOutcomeKind::PreEffectFailed,
                PublisherProofDisposition::PreEffectFailure,
                PublisherProofSubstituteMemberError::ServiceDeadlineExceeded,
            )),
            PublisherProofSubstituteServiceMode::ResponseSizeLimitExceeded => Some((
                PublisherProofSubstituteOutcomeKind::PreEffectFailed,
                PublisherProofDisposition::PreEffectFailure,
                PublisherProofSubstituteMemberError::ResponseSizeLimitExceeded,
            )),
            PublisherProofSubstituteServiceMode::AuthoritativeServiceRefusal => Some((
                PublisherProofSubstituteOutcomeKind::ValueRefused,
                PublisherProofDisposition::ValueRefusal,
                PublisherProofSubstituteMemberError::AuthoritativeServiceRefusal,
            )),
        };
        if let Some((outcome_kind, disposition, member_error)) = outer_edge {
            record_invocation(&mut state, params, &payload, outcome_kind);
            return Err(member_source_error(disposition, member_id, member_error));
        }

        let decoded = match payload
            .evidence
            .decode_receipt(PublisherProofEvidenceReceiptParams {
                accepted_form: accepted.evidence_form,
            }) {
            Ok(decoded) => decoded,
            Err(error) => {
                record_invocation(
                    &mut state,
                    params,
                    &payload,
                    PublisherProofSubstituteOutcomeKind::ValueRefused,
                );
                return Err(declaration_refusal(member_id, error));
            }
        };

        let outcome = evaluate_healthy_evidence(&state, member_id, accepted, decoded);
        let outcome_kind = match &outcome {
            Ok(_) => PublisherProofSubstituteOutcomeKind::Verified,
            Err(err) => match err.disposition() {
                PublisherProofDisposition::PreEffectFailure => {
                    PublisherProofSubstituteOutcomeKind::PreEffectFailed
                }
                PublisherProofDisposition::ValueRefusal
                | PublisherProofDisposition::SettledPostEffectFailure
                | PublisherProofDisposition::AmbiguousInFlightFailure => {
                    PublisherProofSubstituteOutcomeKind::ValueRefused
                }
            },
        };
        record_invocation(&mut state, params, &payload, outcome_kind);
        outcome
    }
}

impl IPublisherProofPort for InMemoryPublisherProofPortSubstitute {
    fn verify_proof<'a>(
        &'a self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a> {
        Box::pin(async move { self.verify_proof_sync(params, payload) })
    }
}
