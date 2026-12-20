//! Public `test-support` builders, `proptest` form generators, malformed-encoding generators, and conformance runner re-exports for [`super`].

pub use super::mock_conformance::{
    persisted_ingest_form_regression_cases, run_ingest_declaration_form_conformance,
};
pub use super::mock_declarations::{
    IngestInputFormBundleOverrides, IngestMemberDeclarationConstructorParamsOverrides,
    IngestOutputFormBundleOverrides, IngestOutputInheritanceOverrides,
    IngestStagePlanParamsOverrides, build_ingest_input_form_bundle,
    build_ingest_member_declaration, build_ingest_member_declaration_constructor_params,
    build_ingest_output_form_bundle, build_ingest_output_inheritance,
    build_ingest_stage_plan_params,
};
pub use super::mock_malformed::{
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product,
};
pub use super::mock_products::{
    DecodeEscrowProvenanceParamsOverrides, DecodeReleaseAttestationParamsOverrides,
    DecodeUpstreamTarballParamsOverrides, EscrowProvenanceProductConstructorParamsOverrides,
    IngestFormConformanceCheck, IngestFormConformanceDeps, IngestFormConformanceError,
    IngestFormConformanceParams, IngestFormConformanceParamsOverrides,
    IngestFormConformancePayload, IngestFormConformancePayloadOverrides,
    IngestFormConformanceReturn, IngestFormConformanceSuccessReturn, IngestFormProductSample,
    IngestFormRegressionCase, ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides, build_decode_escrow_provenance_params,
    build_decode_release_attestation_params, build_decode_upstream_tarball_params,
    build_escrow_provenance_product, build_escrow_provenance_product_constructor_params,
    build_ingest_form_conformance_params, build_ingest_form_conformance_payload,
    build_release_attestation_product, build_release_attestation_product_constructor_params,
    build_upstream_tarball_product, build_upstream_tarball_product_constructor_params,
};
pub use super::mock_proptest::{
    arb_escrow_provenance_product, arb_release_attestation_product, arb_upstream_tarball_product,
};
pub use super::mock_samples::{
    build_escrow_provenance_form_samples, build_release_attestation_form_samples,
    build_upstream_tarball_form_samples,
};
pub use super::mock_values::{
    AdmitTarballBytesParamsOverrides, AttestationStatementConstructorParamsOverrides,
    AttestationStatementFromPartsParamsOverrides, IngestCallBudgetConstructorParamsOverrides,
    PublishedSourceKeyConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_admit_tarball_bytes_params,
    build_attestation_statement_constructor_params, build_attestation_statement_from_parts_params,
    build_attestation_statement_preimage, build_ingest_call_budget,
    build_ingest_call_budget_constructor_params, build_published_source_key,
    build_published_source_key_constructor_params, build_upstream_tarball_size_ceiling,
    build_upstream_tarball_size_ceiling_constructor_params,
};
pub use super::mock_views::{
    AdmitFetchedTarballParamsOverrides, AttestationVerificationQueryViewOverrides,
    BindEscrowProvenanceParamsOverrides, EscrowProvenanceInputViewOverrides,
    EscrowProvenanceRecordViewOverrides, EvaluateAttestationParamsOverrides,
    IngestProductFingerprintParamsOverrides, TarballFetchRequestViewOverrides,
    ValidatedReleaseAttestationViewOverrides, VerifiedUpstreamTarballViewOverrides,
    build_admit_fetched_tarball_params, build_attestation_verification_query_view,
    build_bind_escrow_provenance_params, build_escrow_provenance_input_view,
    build_escrow_provenance_record_view, build_evaluate_attestation_params,
    build_ingest_product_fingerprint_params, build_tarball_fetch_request_view,
    build_validated_release_attestation_view, build_verified_upstream_tarball_view,
};
