//! Public `test-support` builders, `proptest` form generators, malformed-encoding generators, and conformance runner re-exports for [`super`].

pub use super::mock_conformance::{
    persisted_package_host_form_regression_cases, run_package_host_declaration_form_conformance,
};
pub use super::mock_declarations::{
    PackageHostInputFormBundleOverrides, PackageHostMemberDeclarationConstructorParamsOverrides,
    PackageHostOutputFormBundleOverrides, PackageHostOutputInheritanceOverrides,
    PackageHostStagePlanParamsOverrides, build_package_host_input_form_bundle,
    build_package_host_member_declaration,
    build_package_host_member_declaration_constructor_params,
    build_package_host_output_form_bundle, build_package_host_output_inheritance,
    build_package_host_stage_plan_params,
};
pub use super::mock_malformed::{
    arb_malformed_client_evidence_alias_product, arb_malformed_loopback_registry_product,
    arb_malformed_portable_packument_product,
};
pub use super::mock_products::{
    ClientEvidenceAliasProductConstructorParamsOverrides, DecodeClientEvidenceAliasParamsOverrides,
    DecodeLoopbackRegistryParamsOverrides, DecodePortablePackumentParamsOverrides,
    LoopbackRegistryProductConstructorParamsOverrides, PackageHostFormConformanceCheck,
    PackageHostFormConformanceDeps, PackageHostFormConformanceError,
    PackageHostFormConformanceParams, PackageHostFormConformanceParamsOverrides,
    PackageHostFormConformancePayload, PackageHostFormConformancePayloadOverrides,
    PackageHostFormConformanceReturn, PackageHostFormConformanceSuccessReturn,
    PackageHostFormProductSample, PackageHostFormRegressionCase,
    PortablePackumentProductConstructorParamsOverrides, build_client_evidence_alias_product,
    build_client_evidence_alias_product_constructor_params,
    build_decode_client_evidence_alias_params, build_decode_loopback_registry_params,
    build_decode_portable_packument_params, build_loopback_registry_product,
    build_loopback_registry_product_constructor_params, build_package_host_form_conformance_params,
    build_package_host_form_conformance_payload, build_portable_packument_product,
    build_portable_packument_product_constructor_params,
};
pub use super::mock_proptest::{
    arb_client_evidence_alias_product, arb_loopback_registry_product,
    arb_portable_packument_product,
};
pub use super::mock_samples::{
    build_client_evidence_alias_form_samples, build_loopback_registry_form_samples,
    build_portable_packument_form_samples,
};
pub use super::mock_values::{
    CanonicalRegistryHostConstructorParamsOverrides, CanonicalTarballUrlConstructorParamsOverrides,
    CanonicalTarballUrlFromAliasParamsOverrides, CompetingAssetRootsConstructorParamsOverrides,
    DistTagNameConstructorParamsOverrides, PackageAliasKeyConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, PreParseRequestCeilingConstructorParamsOverrides,
    SignedAliasStatementConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_canonical_registry_host, build_canonical_registry_host_constructor_params,
    build_canonical_tarball_url, build_canonical_tarball_url_constructor_params,
    build_canonical_tarball_url_from_alias_params, build_competing_asset_roots,
    build_competing_asset_roots_constructor_params, build_dist_tag_name,
    build_dist_tag_name_constructor_params, build_package_alias_key,
    build_package_alias_key_constructor_params, build_package_integrity_digest,
    build_package_integrity_digest_constructor_params, build_package_name,
    build_package_name_constructor_params, build_package_version,
    build_package_version_constructor_params, build_pre_parse_request_ceiling,
    build_pre_parse_request_ceiling_constructor_params, build_signed_alias_statement,
    build_signed_alias_statement_constructor_params, build_validated_package_alias_key_params,
};
pub use super::mock_views::{
    AliasLookupQueryViewOverrides, AssembledPackumentViewOverrides,
    ClientHeldAliasEvidenceOverrides, EvaluateAliasCandidatesParamsOverrides,
    LedgerAliasCandidateOverrides, LoopbackInboundRequestViewOverrides,
    PackumentSynthesisInputViewOverrides, PackumentVersionInputOverrides,
    PackumentVersionRecordOverrides, ProductFingerprintParamsOverrides,
    RawLoopbackRequestParamsOverrides, SynthesizePortablePackumentParamsOverrides,
    build_alias_lookup_query_view, build_assembled_packument_view,
    build_client_held_alias_evidence, build_evaluate_alias_candidates_params,
    build_ledger_alias_candidate, build_loopback_inbound_request_view,
    build_packument_synthesis_input_view, build_packument_version_input,
    build_packument_version_record, build_product_fingerprint_params,
    build_raw_loopback_request_params, build_synthesize_portable_packument_params,
};
