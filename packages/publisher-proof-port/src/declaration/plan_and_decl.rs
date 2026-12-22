//! Validated constructors, accessors, and lookup methods for [`PublisherProofPlanParams`] and [`PublisherProofMemberDeclaration`] in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::interface::{
    MAX_DECLARED_FORMS_PER_MEMBER, MAX_PROOF_VALIDITY_WINDOW_SECONDS,
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PackageProvenanceAvailability,
    PublisherProofCrashRepetitionPolicy, PublisherProofEvidenceFormDescriptor,
    PublisherProofFinalityMode, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofMemberDeclarationConstructorParams, PublisherProofMemberDeclarationTryNewReturn,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams,
    PublisherProofPlanParamsTryNewReturn, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor,
};
use super::interface_error::PublisherProofDeclarationError;

impl PublisherProofPlanParams {
    /// Validates authority-posture alignment and validity-window bounds to construct [`PublisherProofPlanParams`].
    pub fn try_new(
        params: PublisherProofPlanParamsConstructorParams,
    ) -> PublisherProofPlanParamsTryNewReturn {
        let expected_posture = params.proof_purpose.required_authority_posture();
        if params.authority_posture != expected_posture {
            return Err(PublisherProofDeclarationError::AuthorityPostureMismatch {
                purpose: params.proof_purpose,
                expected_posture,
                actual_posture: params.authority_posture,
            });
        }
        if !(MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS)
            .contains(&params.max_proof_validity_window_seconds)
        {
            return Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                actual_seconds: params.max_proof_validity_window_seconds,
                min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
            });
        }
        Ok(Self {
            proof_purpose: params.proof_purpose,
            authority_posture: params.authority_posture,
            principal_form: params.principal_form,
            provenance_availability: params.provenance_availability,
            minimum_proof_class: params.minimum_proof_class,
            max_proof_validity_window_seconds: params.max_proof_validity_window_seconds,
        })
    }

    /// Configured verification purpose.
    #[must_use]
    pub const fn proof_purpose(self) -> PublisherProofPurpose {
        self.proof_purpose
    }

    /// Validated deployment authority posture matching `proof_purpose`.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        self.authority_posture
    }

    /// Configured claimant principal identifier form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.principal_form
    }

    /// Per-package Sigstore provenance availability posture.
    #[must_use]
    pub const fn provenance_availability(self) -> PackageProvenanceAvailability {
        self.provenance_availability
    }

    /// Minimum admissible proof class for this stage.
    #[must_use]
    pub const fn minimum_proof_class(self) -> ClaimProofClassIdentifier {
        self.minimum_proof_class
    }

    /// Maximum permitted verification verdict validity window in seconds.
    #[must_use]
    pub const fn max_proof_validity_window_seconds(self) -> u64 {
        self.max_proof_validity_window_seconds
    }

    /// Returns `true` if `identifier` meets both `minimum_proof_class` and `provenance_availability` rules (`PC-01`, `PC-03`).
    #[must_use]
    pub const fn admits_member(self, identifier: PublisherProofIdentifier) -> bool {
        identifier.is_at_least_as_strong_as(self.minimum_proof_class)
            && identifier.satisfies_availability(self.provenance_availability)
    }
}

impl PublisherProofMemberDeclaration {
    /// Validates form-set cardinality, proof-class alignment, verdict bijection, non-irreversible effect profile, and validity window to construct [`PublisherProofMemberDeclaration`].
    pub fn try_new(
        params: PublisherProofMemberDeclarationConstructorParams,
    ) -> PublisherProofMemberDeclarationTryNewReturn {
        if params.accepted_evidence_forms.is_empty() || params.emitted_verdict_forms.is_empty() {
            return Err(PublisherProofDeclarationError::EmptyDeclaredFormSet);
        }
        if params.accepted_evidence_forms.len() > MAX_DECLARED_FORMS_PER_MEMBER {
            return Err(
                PublisherProofDeclarationError::DeclaredFormCountExceedsMaximum {
                    actual_count: params.accepted_evidence_forms.len(),
                    max_count: MAX_DECLARED_FORMS_PER_MEMBER,
                },
            );
        }
        if params.emitted_verdict_forms.len() > MAX_DECLARED_FORMS_PER_MEMBER {
            return Err(
                PublisherProofDeclarationError::DeclaredFormCountExceedsMaximum {
                    actual_count: params.emitted_verdict_forms.len(),
                    max_count: MAX_DECLARED_FORMS_PER_MEMBER,
                },
            );
        }

        let expected_class = params.identifier.proof_class();
        for &ev_form in &params.accepted_evidence_forms {
            if ev_form.proof_class() != expected_class {
                return Err(PublisherProofDeclarationError::ProofClassMismatch {
                    expected_class,
                    actual_class: ev_form.proof_class(),
                });
            }
        }
        for &vd_form in &params.emitted_verdict_forms {
            if vd_form.proof_class() != expected_class {
                return Err(PublisherProofDeclarationError::ProofClassMismatch {
                    expected_class,
                    actual_class: vd_form.proof_class(),
                });
            }
        }

        let projected_verdicts: BTreeSet<PublisherProofVerdictFormDescriptor> = params
            .accepted_evidence_forms
            .iter()
            .copied()
            .map(PublisherProofEvidenceFormDescriptor::emitted_verdict_form)
            .collect();
        if projected_verdicts != params.emitted_verdict_forms {
            return Err(PublisherProofDeclarationError::EmittedVerdictFormBijectionMismatch);
        }

        if params.performs_irreversible_side_effect {
            return Err(PublisherProofDeclarationError::IrreversibleSideEffectForbidden);
        }
        if !params.can_raise_post_admission_refusal {
            return Err(PublisherProofDeclarationError::PostAdmissionRefusalRequired);
        }
        if params.refusal_can_follow_own_effect {
            return Err(PublisherProofDeclarationError::RefusalAfterOwnEffectForbidden);
        }
        if params.has_inner_family_selections {
            return Err(PublisherProofDeclarationError::InnerFamilySelectionsForbidden);
        }
        if !(MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS)
            .contains(&params.max_supported_validity_window_seconds)
        {
            return Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                actual_seconds: params.max_supported_validity_window_seconds,
                min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
            });
        }

        Ok(Self {
            identifier: params.identifier,
            accepted_evidence_forms: params.accepted_evidence_forms,
            emitted_verdict_forms: params.emitted_verdict_forms,
            finality_mode: params.finality_mode,
            crash_repetition_policy: params.crash_repetition_policy,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
            has_inner_family_selections: params.has_inner_family_selections,
            max_supported_validity_window_seconds: params.max_supported_validity_window_seconds,
        })
    }

    /// Declared family member identifier.
    #[must_use]
    pub const fn identifier(&self) -> PublisherProofIdentifier {
        self.identifier
    }

    /// Deterministic ordered set of accepted evidence forms.
    #[must_use]
    pub fn accepted_evidence_forms(&self) -> &BTreeSet<PublisherProofEvidenceFormDescriptor> {
        &self.accepted_evidence_forms
    }

    /// Deterministic ordered set of emitted verdict forms.
    #[must_use]
    pub fn emitted_verdict_forms(&self) -> &BTreeSet<PublisherProofVerdictFormDescriptor> {
        &self.emitted_verdict_forms
    }

    /// Declared finality mode (`NonIrreversible`).
    #[must_use]
    pub const fn finality_mode(&self) -> PublisherProofFinalityMode {
        self.finality_mode
    }

    /// Declared crash-repetition policy (`SafeIdempotentRetry`).
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> PublisherProofCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Always `false` for validated `publisher-proof-port` member declarations.
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Always `true` for validated `publisher-proof-port` member declarations.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Always `false` for validated `publisher-proof-port` member declarations.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }

    /// Always `false` for validated `publisher-proof-port` member declarations.
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        self.has_inner_family_selections
    }

    /// Maximum supported verdict validity window in seconds.
    #[must_use]
    pub const fn max_supported_validity_window_seconds(&self) -> u64 {
        self.max_supported_validity_window_seconds
    }

    /// Returns `true` if `form` is declared in `accepted_evidence_forms`.
    #[must_use]
    pub fn accepts_evidence_form(&self, form: PublisherProofEvidenceFormDescriptor) -> bool {
        self.accepted_evidence_forms.contains(&form)
    }

    /// Returns `true` if `form` is declared in `emitted_verdict_forms`.
    #[must_use]
    pub fn emits_verdict_form(&self, form: PublisherProofVerdictFormDescriptor) -> bool {
        self.emitted_verdict_forms.contains(&form)
    }

    /// Projects `form.emitted_verdict_form()` if and only if `form` is accepted by this member.
    #[must_use]
    pub fn emitted_verdict_form_for(
        &self,
        form: PublisherProofEvidenceFormDescriptor,
    ) -> Option<PublisherProofVerdictFormDescriptor> {
        if self.accepts_evidence_form(form) {
            Some(form.emitted_verdict_form())
        } else {
            None
        }
    }
}
