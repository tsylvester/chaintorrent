//! Reusable `test-support` `Option`-override builders for [`ChainFormsDeclaration`], conformance regression/parameter structs, and [`mock_run_chain_forms_declaration_conformance`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainWordLayout,
};
use super::interface_error::{
    ChainFormsDeclarationConformanceCheck, ChainFormsDeclarationConformanceDeps,
    ChainFormsDeclarationConformanceParams, ChainFormsDeclarationConformancePayload,
    ChainFormsDeclarationConformanceReturn, ChainFormsDeclarationConformanceSuccessReturn,
    ChainFormsDeclarationProductSample, ChainFormsDeclarationRegressionCase,
};
use super::interface_plan_and_decl::{
    ChainFormsCrashRepetition, ChainFormsDeclaration, ChainFormsDeclarationValidatedSuccessReturn,
    ChainFormsEffectPosture, ChainFormsInnerSelections,
};
use super::mock::{
    ChainStatementTranscriptConstructorParamsOverrides, build_chain_statement_transcript_product,
};

/// Optional field overrides for [`build_chain_forms_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationOverrides {
    pub identifier: Option<ChainFormsIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub identity_form: Option<ChainIdentityFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    pub required_replay_mode: Option<ReplayKeyingModeIdentifier>,
    pub rotation_authority_schemes: Option<&'static [SignatureSchemeId]>,
    pub accepted_operations: Option<&'static [ChainFormsOperationKind]>,
    pub accepted_capability_choices: Option<&'static [AlgebraicCapabilityChoice]>,
    pub accepted_compatibility_statement_forms:
        Option<&'static [CompatibilityStatementFormDescriptor]>,
    pub accepted_handshake_commitment_forms:
        Option<&'static [HandshakeKeyCommitmentFormDescriptor]>,
    pub accepted_pq_anchor_forms: Option<&'static [PqKeyCommitmentFormDescriptor]>,
    pub accepted_did_anchor_forms: Option<&'static [DidDocumentAnchorFormDescriptor]>,
    pub accepted_asset_root_schemes: Option<&'static [CommitmentSchemeId]>,
    pub accepted_delivery_statement_forms: Option<&'static [DeliveryStatementFormDescriptor]>,
    pub accepted_delivery_transcript_forms:
        Option<&'static [ChainDeliveryTranscriptFormDescriptor]>,
    pub accepted_pop_statement_forms: Option<&'static [PopStatementFormDescriptor]>,
    pub accepted_pop_transcript_forms: Option<&'static [ChainPopTranscriptFormDescriptor]>,
    pub accepted_intent_signer_schemes: Option<&'static [SignatureSchemeId]>,
    pub accepted_intent_transcript_forms: Option<&'static [ChainIntentTranscriptFormDescriptor]>,
    pub accepted_signed_intent_forms: Option<&'static [SignedIntentFormDescriptor]>,
    pub accepted_claim_voucher_forms: Option<&'static [ClaimVoucherFormDescriptor]>,
    pub effect_posture: Option<ChainFormsEffectPosture>,
    pub crash_repetition: Option<ChainFormsCrashRepetition>,
    pub inner_selections: Option<ChainFormsInnerSelections>,
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a [`ChainFormsDeclaration`], defaulting to [`ChainFormsDeclaration::for_identifier`] for `identifier`.
pub fn build_chain_forms_declaration(
    overrides: ChainFormsDeclarationOverrides,
) -> ChainFormsDeclaration {
    let id = overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm);
    let base = ChainFormsDeclaration::for_identifier(id);
    ChainFormsDeclaration {
        identifier: id,
        word_layout: overrides.word_layout.unwrap_or(base.word_layout),
        identity_form: overrides.identity_form.unwrap_or(base.identity_form),
        principal_form: overrides.principal_form.unwrap_or(base.principal_form),
        entitlement_form: overrides.entitlement_form.unwrap_or(base.entitlement_form),
        caip2_namespace: overrides.caip2_namespace.unwrap_or(base.caip2_namespace),
        required_replay_mode: overrides
            .required_replay_mode
            .unwrap_or(base.required_replay_mode),
        rotation_authority_schemes: overrides
            .rotation_authority_schemes
            .unwrap_or(base.rotation_authority_schemes),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or(base.accepted_operations),
        accepted_capability_choices: overrides
            .accepted_capability_choices
            .unwrap_or(base.accepted_capability_choices),
        accepted_compatibility_statement_forms: overrides
            .accepted_compatibility_statement_forms
            .unwrap_or(base.accepted_compatibility_statement_forms),
        accepted_handshake_commitment_forms: overrides
            .accepted_handshake_commitment_forms
            .unwrap_or(base.accepted_handshake_commitment_forms),
        accepted_pq_anchor_forms: overrides
            .accepted_pq_anchor_forms
            .unwrap_or(base.accepted_pq_anchor_forms),
        accepted_did_anchor_forms: overrides
            .accepted_did_anchor_forms
            .unwrap_or(base.accepted_did_anchor_forms),
        accepted_asset_root_schemes: overrides
            .accepted_asset_root_schemes
            .unwrap_or(base.accepted_asset_root_schemes),
        accepted_delivery_statement_forms: overrides
            .accepted_delivery_statement_forms
            .unwrap_or(base.accepted_delivery_statement_forms),
        accepted_delivery_transcript_forms: overrides
            .accepted_delivery_transcript_forms
            .unwrap_or(base.accepted_delivery_transcript_forms),
        accepted_pop_statement_forms: overrides
            .accepted_pop_statement_forms
            .unwrap_or(base.accepted_pop_statement_forms),
        accepted_pop_transcript_forms: overrides
            .accepted_pop_transcript_forms
            .unwrap_or(base.accepted_pop_transcript_forms),
        accepted_intent_signer_schemes: overrides
            .accepted_intent_signer_schemes
            .unwrap_or(base.accepted_intent_signer_schemes),
        accepted_intent_transcript_forms: overrides
            .accepted_intent_transcript_forms
            .unwrap_or(base.accepted_intent_transcript_forms),
        accepted_signed_intent_forms: overrides
            .accepted_signed_intent_forms
            .unwrap_or(base.accepted_signed_intent_forms),
        accepted_claim_voucher_forms: overrides
            .accepted_claim_voucher_forms
            .unwrap_or(base.accepted_claim_voucher_forms),
        effect_posture: overrides.effect_posture.unwrap_or(base.effect_posture),
        crash_repetition: overrides.crash_repetition.unwrap_or(base.crash_repetition),
        inner_selections: overrides.inner_selections.unwrap_or(base.inner_selections),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(base.can_raise_post_admission_refusal),
    }
}

/// Optional field overrides for [`build_chain_forms_declaration_validated_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationValidatedSuccessReturnOverrides {
    pub identifier: Option<ChainFormsIdentifier>,
}

/// Builds a [`ChainFormsDeclarationValidatedSuccessReturn`].
pub fn build_chain_forms_declaration_validated_success_return(
    overrides: ChainFormsDeclarationValidatedSuccessReturnOverrides,
) -> ChainFormsDeclarationValidatedSuccessReturn {
    ChainFormsDeclarationValidatedSuccessReturn {
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm),
    }
}

/// Optional field overrides for [`build_chain_forms_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainFormsDeclarationRegressionCaseOverrides {
    pub check: Option<ChainFormsDeclarationConformanceCheck>,
    pub sample: Option<ChainFormsDeclarationProductSample>,
}

/// Builds a valid [`ChainFormsDeclarationRegressionCase`].
pub fn build_chain_forms_declaration_regression_case(
    overrides: ChainFormsDeclarationRegressionCaseOverrides,
) -> ChainFormsDeclarationRegressionCase {
    ChainFormsDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            ChainFormsDeclarationProductSample::StatementTranscript(
                build_chain_statement_transcript_product(
                    ChainStatementTranscriptConstructorParamsOverrides::default(),
                ),
            )
        }),
    }
}

/// Fieldless overrides struct for [`build_chain_forms_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationConformanceDepsOverrides;

/// Builds [`ChainFormsDeclarationConformanceDeps`].
pub fn build_chain_forms_declaration_conformance_deps(
    _overrides: ChainFormsDeclarationConformanceDepsOverrides,
) -> ChainFormsDeclarationConformanceDeps {
    ChainFormsDeclarationConformanceDeps
}

/// Optional field overrides for [`build_chain_forms_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationConformanceParamsOverrides {
    pub proptest_cases: Option<u32>,
    pub seed: Option<[u8; 32]>,
}

/// Builds [`ChainFormsDeclarationConformanceParams`] (`8` seeded cases per variant by default).
pub fn build_chain_forms_declaration_conformance_params(
    overrides: ChainFormsDeclarationConformanceParamsOverrides,
) -> ChainFormsDeclarationConformanceParams {
    ChainFormsDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides.seed.unwrap_or([0xCF_u8; 32]),
    }
}

/// Optional field overrides for [`build_chain_forms_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainFormsDeclarationConformancePayloadOverrides {
    pub regression_cases: Option<Vec<ChainFormsDeclarationRegressionCase>>,
}

/// Builds [`ChainFormsDeclarationConformancePayload`].
pub fn build_chain_forms_declaration_conformance_payload(
    overrides: ChainFormsDeclarationConformancePayloadOverrides,
) -> ChainFormsDeclarationConformancePayload {
    ChainFormsDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_chain_forms_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationConformanceSuccessReturnOverrides {
    pub cases_verified: Option<usize>,
}

/// Builds [`ChainFormsDeclarationConformanceSuccessReturn`].
pub fn build_chain_forms_declaration_conformance_success_return(
    overrides: ChainFormsDeclarationConformanceSuccessReturnOverrides,
) -> ChainFormsDeclarationConformanceSuccessReturn {
    ChainFormsDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock matching [`super::ChainFormsDeclarationConformanceFn`] with zero extra parameters.
pub fn mock_run_chain_forms_declaration_conformance(
    _deps: &ChainFormsDeclarationConformanceDeps,
    _params: ChainFormsDeclarationConformanceParams,
    payload: ChainFormsDeclarationConformancePayload,
) -> ChainFormsDeclarationConformanceReturn {
    Ok(ChainFormsDeclarationConformanceSuccessReturn {
        cases_verified: payload.regression_cases.len(),
    })
}
