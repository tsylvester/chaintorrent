//! Reusable `test-support` closed-form arrays, plan/declaration/conformance `Option`-override builders, and conformance function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::interface::{
    PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
    PublisherProofEvidenceFormDescriptor, PublisherProofFieldInheritance,
    PublisherProofFinalityMode, PublisherProofIdentifier, PublisherProofInheritedField,
    PublisherProofInputSlot, PublisherProofMemberDeclaration,
    PublisherProofMemberDeclarationConstructorParams, PublisherProofPlanParams,
    PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};
use super::interface_error::{
    MalformedEvidenceSample, MalformedVerdictSample, PublisherProofConformanceCheck,
    PublisherProofConformanceDeps, PublisherProofConformanceParams,
    PublisherProofConformancePayload, PublisherProofConformanceRegressionCase,
    PublisherProofConformanceReturn, PublisherProofConformanceSample,
    PublisherProofConformanceSuccessReturn, PublisherProofDeclarationFuzzRegressionCase,
};
use super::interface_products::PublisherProofEvidenceView;
use super::mock_products::{
    SigstoreProvenanceEvidenceViewOverrides, build_sigstore_provenance_evidence_view,
};

pub(super) const DEFAULT_VALIDITY_WINDOW_SECONDS: u64 = 3_600;
pub(super) const DEFAULT_PROPTEST_CASES: u32 = 16;
pub(super) const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x4B_u8; 32];

/// Complete strictly ascending closed array of all eight [`PublisherProofEvidenceFormDescriptor`] combinations.
pub const ALL_EVIDENCE_FORM_DESCRIPTORS: [PublisherProofEvidenceFormDescriptor; 8] = [
    PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    },
    PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    },
    PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    },
    PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    },
];

/// Complete strictly ascending closed array of all eight [`PublisherProofVerdictFormDescriptor`] combinations.
pub const ALL_VERDICT_FORM_DESCRIPTORS: [PublisherProofVerdictFormDescriptor; 8] = [
    PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    },
    PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    },
    PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    },
    PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    },
    PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    },
];

/// Optional field overrides for [`build_publisher_proof_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofFieldInheritanceOverrides {
    /// Optional replacement `output_field`.
    pub output_field: Option<PublisherProofInheritedField>,
    /// Optional replacement `source_slot`.
    pub source_slot: Option<PublisherProofInputSlot>,
}

/// Builds a valid [`PublisherProofFieldInheritance`].
#[must_use]
pub fn build_publisher_proof_field_inheritance(
    overrides: PublisherProofFieldInheritanceOverrides,
) -> PublisherProofFieldInheritance {
    PublisherProofFieldInheritance {
        output_field: overrides
            .output_field
            .unwrap_or(PublisherProofInheritedField::PrincipalForm),
        source_slot: overrides
            .source_slot
            .unwrap_or(PublisherProofInputSlot::Evidence),
    }
}

/// Optional field overrides for [`build_publisher_proof_plan_params_constructor_params`] and [`build_publisher_proof_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofPlanParamsConstructorParamsOverrides {
    /// Optional replacement `proof_purpose`.
    pub proof_purpose: Option<PublisherProofPurpose>,
    /// Optional replacement `authority_posture`.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement `principal_form`.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `provenance_availability`.
    pub provenance_availability: Option<PackageProvenanceAvailability>,
    /// Optional replacement `minimum_proof_class`.
    pub minimum_proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement `max_proof_validity_window_seconds`.
    pub max_proof_validity_window_seconds: Option<u64>,
}

/// Builds valid [`PublisherProofPlanParamsConstructorParams`] aligned with `proof_purpose`.
#[must_use]
pub fn build_publisher_proof_plan_params_constructor_params(
    overrides: PublisherProofPlanParamsConstructorParamsOverrides,
) -> PublisherProofPlanParamsConstructorParams {
    let proof_purpose = overrides
        .proof_purpose
        .unwrap_or(PublisherProofPurpose::ExplicitPublishing);
    let authority_posture = overrides
        .authority_posture
        .unwrap_or_else(|| proof_purpose.required_authority_posture());
    PublisherProofPlanParamsConstructorParams {
        proof_purpose,
        authority_posture,
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        provenance_availability: overrides
            .provenance_availability
            .unwrap_or(PackageProvenanceAvailability::Available),
        minimum_proof_class: overrides
            .minimum_proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        max_proof_validity_window_seconds: overrides
            .max_proof_validity_window_seconds
            .unwrap_or(DEFAULT_VALIDITY_WINDOW_SECONDS),
    }
}

/// Builds a validated [`PublisherProofPlanParams`] via [`PublisherProofPlanParams::try_new`].
#[must_use]
pub fn build_publisher_proof_plan_params(
    overrides: PublisherProofPlanParamsConstructorParamsOverrides,
) -> PublisherProofPlanParams {
    PublisherProofPlanParams::try_new(build_publisher_proof_plan_params_constructor_params(
        overrides,
    ))
    .expect("built PublisherProofPlanParamsConstructorParams satisfy plan-params invariants")
}

/// Optional field overrides for [`build_publisher_proof_member_declaration_constructor_params`] and [`build_publisher_proof_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement `identifier`.
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement `accepted_evidence_forms`.
    pub accepted_evidence_forms: Option<BTreeSet<PublisherProofEvidenceFormDescriptor>>,
    /// Optional replacement `emitted_verdict_forms`.
    pub emitted_verdict_forms: Option<BTreeSet<PublisherProofVerdictFormDescriptor>>,
    /// Optional replacement `finality_mode`.
    pub finality_mode: Option<PublisherProofFinalityMode>,
    /// Optional replacement `crash_repetition_policy`.
    pub crash_repetition_policy: Option<PublisherProofCrashRepetitionPolicy>,
    /// Optional replacement `performs_irreversible_side_effect`.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement `can_raise_post_admission_refusal`.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect`.
    pub refusal_can_follow_own_effect: Option<bool>,
    /// Optional replacement `has_inner_family_selections`.
    pub has_inner_family_selections: Option<bool>,
    /// Optional replacement `max_supported_validity_window_seconds`.
    pub max_supported_validity_window_seconds: Option<u64>,
}

/// Builds valid [`PublisherProofMemberDeclarationConstructorParams`] aligned with `identifier`.
#[must_use]
pub fn build_publisher_proof_member_declaration_constructor_params(
    overrides: PublisherProofMemberDeclarationConstructorParamsOverrides,
) -> PublisherProofMemberDeclarationConstructorParams {
    let identifier = overrides
        .identifier
        .unwrap_or(PublisherProofIdentifier::Provenance);
    let accepted_evidence_forms = overrides.accepted_evidence_forms.unwrap_or_else(|| {
        ALL_EVIDENCE_FORM_DESCRIPTORS
            .iter()
            .copied()
            .filter(|form| form.proof_class() == identifier.proof_class())
            .collect()
    });
    let emitted_verdict_forms = overrides.emitted_verdict_forms.unwrap_or_else(|| {
        accepted_evidence_forms
            .iter()
            .copied()
            .map(PublisherProofEvidenceFormDescriptor::emitted_verdict_form)
            .collect()
    });
    PublisherProofMemberDeclarationConstructorParams {
        identifier,
        accepted_evidence_forms,
        emitted_verdict_forms,
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PublisherProofFinalityMode::NonIrreversible),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(false),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
        has_inner_family_selections: overrides.has_inner_family_selections.unwrap_or(false),
        max_supported_validity_window_seconds: overrides
            .max_supported_validity_window_seconds
            .unwrap_or(DEFAULT_VALIDITY_WINDOW_SECONDS),
    }
}

/// Builds a validated [`PublisherProofMemberDeclaration`] via [`PublisherProofMemberDeclaration::try_new`].
#[must_use]
pub fn build_publisher_proof_member_declaration(
    overrides: PublisherProofMemberDeclarationConstructorParamsOverrides,
) -> PublisherProofMemberDeclaration {
    PublisherProofMemberDeclaration::try_new(
        build_publisher_proof_member_declaration_constructor_params(overrides),
    )
    .expect("built PublisherProofMemberDeclarationConstructorParams satisfy declaration invariants")
}

/// Optional field overrides for [`build_malformed_evidence_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedEvidenceSampleOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<PublisherProofEvidenceFormDescriptor>,
    /// Optional replacement `raw_encoding`.
    pub raw_encoding: Option<Vec<u8>>,
}

/// Builds a [`MalformedEvidenceSample`] carrying a guaranteed-malformed raw payload.
#[must_use]
pub fn build_malformed_evidence_sample(
    overrides: MalformedEvidenceSampleOverrides,
) -> MalformedEvidenceSample {
    MalformedEvidenceSample {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(ALL_EVIDENCE_FORM_DESCRIPTORS[0]),
        raw_encoding: overrides.raw_encoding.unwrap_or_else(|| vec![0xFF_u8; 8]),
    }
}

/// Optional field overrides for [`build_malformed_verdict_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedVerdictSampleOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<PublisherProofVerdictFormDescriptor>,
    /// Optional replacement `raw_encoding`.
    pub raw_encoding: Option<Vec<u8>>,
}

/// Builds a [`MalformedVerdictSample`] carrying a guaranteed-malformed raw payload.
#[must_use]
pub fn build_malformed_verdict_sample(
    overrides: MalformedVerdictSampleOverrides,
) -> MalformedVerdictSample {
    MalformedVerdictSample {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(ALL_VERDICT_FORM_DESCRIPTORS[0]),
        raw_encoding: overrides.raw_encoding.unwrap_or_else(|| vec![0xFF_u8; 8]),
    }
}

/// Optional field overrides for [`build_publisher_proof_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofConformanceRegressionCaseOverrides {
    /// Optional replacement `check`.
    pub check: Option<PublisherProofConformanceCheck>,
    /// Optional replacement `sample`.
    pub sample: Option<PublisherProofConformanceSample>,
}

/// Builds a valid [`PublisherProofConformanceRegressionCase`].
#[must_use]
pub fn build_publisher_proof_conformance_regression_case(
    overrides: PublisherProofConformanceRegressionCaseOverrides,
) -> PublisherProofConformanceRegressionCase {
    let check = overrides
        .check
        .unwrap_or(PublisherProofConformanceCheck::EvidenceValidRoundTrip);
    let sample = overrides.sample.unwrap_or_else(|| {
        PublisherProofConformanceSample::ValidEvidence(Box::new(
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(
                    SigstoreProvenanceEvidenceViewOverrides::default(),
                ),
            ),
        ))
    });
    PublisherProofConformanceRegressionCase { check, sample }
}

/// Optional field overrides for [`build_publisher_proof_declaration_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofDeclarationFuzzRegressionCaseOverrides {
    /// Optional replacement `raw_input`.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`PublisherProofDeclarationFuzzRegressionCase`].
#[must_use]
pub fn build_publisher_proof_declaration_fuzz_regression_case(
    overrides: PublisherProofDeclarationFuzzRegressionCaseOverrides,
) -> PublisherProofDeclarationFuzzRegressionCase {
    PublisherProofDeclarationFuzzRegressionCase {
        raw_input: overrides
            .raw_input
            .unwrap_or_else(|| vec![1_u8, 1_u8, 0_u8, 0_u8]),
    }
}

/// Optional field overrides for [`build_publisher_proof_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceDepsOverrides;

/// Builds a stateless [`PublisherProofConformanceDeps`].
#[must_use]
pub fn build_publisher_proof_conformance_deps(
    _overrides: PublisherProofConformanceDepsOverrides,
) -> PublisherProofConformanceDeps {
    PublisherProofConformanceDeps
}

/// Optional field overrides for [`build_publisher_proof_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`PublisherProofConformanceParams`].
#[must_use]
pub fn build_publisher_proof_conformance_params(
    overrides: PublisherProofConformanceParamsOverrides,
) -> PublisherProofConformanceParams {
    PublisherProofConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_publisher_proof_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<PublisherProofConformanceRegressionCase>>,
}

/// Builds a valid [`PublisherProofConformancePayload`].
#[must_use]
pub fn build_publisher_proof_conformance_payload(
    overrides: PublisherProofConformancePayloadOverrides,
) -> PublisherProofConformancePayload {
    PublisherProofConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publisher_proof_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds a [`PublisherProofConformanceSuccessReturn`].
#[must_use]
pub fn build_publisher_proof_conformance_success_return(
    overrides: PublisherProofConformanceSuccessReturnOverrides,
) -> PublisherProofConformanceSuccessReturn {
    PublisherProofConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Function mock matching [`super::PublisherProofConformanceFn`] for callers injecting the conformance runner.
pub fn mock_run_publisher_proof_declaration_form_conformance(
    _deps: &PublisherProofConformanceDeps,
    _params: PublisherProofConformanceParams,
    _payload: PublisherProofConformancePayload,
) -> PublisherProofConformanceReturn {
    Ok(build_publisher_proof_conformance_success_return(
        PublisherProofConformanceSuccessReturnOverrides::default(),
    ))
}
