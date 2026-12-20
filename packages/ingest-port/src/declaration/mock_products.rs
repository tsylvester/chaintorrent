//! `test-support` builders for boundary products and conformance runner types in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, EscrowProvenanceProduct,
    EscrowProvenanceProductConstructorParams, EscrowProvenanceView, IngestAttestationSchemePolicy,
    IngestDeclarationError, IngestIdentifier, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, ReleaseAttestationProductConstructorParams, ReleaseAttestationView,
    TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
};
use super::mock_conformance::persisted_ingest_form_regression_cases;
use super::mock_values::{
    IngestCallBudgetConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};
use super::mock_views::{
    AttestationVerificationQueryViewOverrides, EscrowProvenanceInputViewOverrides,
    EscrowProvenanceRecordViewOverrides, TarballFetchRequestViewOverrides,
    ValidatedReleaseAttestationViewOverrides, VerifiedUpstreamTarballViewOverrides,
    build_attestation_verification_query_view, build_escrow_provenance_input_view,
    build_escrow_provenance_record_view, build_tarball_fetch_request_view,
    build_validated_release_attestation_view, build_verified_upstream_tarball_view,
};

/// Optional field overrides for [`build_upstream_tarball_product_constructor_params`] and [`build_upstream_tarball_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamTarballProductConstructorParamsOverrides {
    /// Optional replacement upstream tarball form descriptor.
    pub form_descriptor: Option<UpstreamTarballFormDescriptor>,
    /// Optional replacement upstream tarball view.
    pub view: Option<UpstreamTarballView>,
}

/// Builds valid [`UpstreamTarballProductConstructorParams`].
#[must_use]
pub fn build_upstream_tarball_product_constructor_params(
    overrides: UpstreamTarballProductConstructorParamsOverrides,
) -> UpstreamTarballProductConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or_else(|| UpstreamTarballFormDescriptor::FetchRequest {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                tarball_ceiling: build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
                ),
                call_budget: build_ingest_call_budget(
                    IngestCallBudgetConstructorParamsOverrides::default(),
                ),
                mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        UpstreamTarballFormDescriptor::FetchRequest { .. } => UpstreamTarballView::FetchRequest(
            build_tarball_fetch_request_view(TarballFetchRequestViewOverrides::default()),
        ),
        UpstreamTarballFormDescriptor::VerifiedTarball { .. } => {
            UpstreamTarballView::VerifiedTarball(build_verified_upstream_tarball_view(
                VerifiedUpstreamTarballViewOverrides::default(),
            ))
        }
    });
    UpstreamTarballProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`UpstreamTarballProduct`] via [`UpstreamTarballProduct::try_new`].
#[must_use]
pub fn build_upstream_tarball_product(
    overrides: UpstreamTarballProductConstructorParamsOverrides,
) -> UpstreamTarballProduct {
    UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(overrides))
        .expect("built UpstreamTarballProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_upstream_tarball_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeUpstreamTarballParamsOverrides {
    /// Optional replacement accepted upstream tarball form descriptor.
    pub accepted_form: Option<UpstreamTarballFormDescriptor>,
}

/// Builds valid [`DecodeUpstreamTarballParams`].
#[must_use]
pub fn build_decode_upstream_tarball_params(
    overrides: DecodeUpstreamTarballParamsOverrides,
) -> DecodeUpstreamTarballParams {
    DecodeUpstreamTarballParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            UpstreamTarballFormDescriptor::FetchRequest {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                tarball_ceiling: build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
                ),
                call_budget: build_ingest_call_budget(
                    IngestCallBudgetConstructorParamsOverrides::default(),
                ),
                mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            }
        }),
    }
}

/// Optional field overrides for [`build_release_attestation_product_constructor_params`] and [`build_release_attestation_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseAttestationProductConstructorParamsOverrides {
    /// Optional replacement release-attestation form descriptor.
    pub form_descriptor: Option<ReleaseAttestationFormDescriptor>,
    /// Optional replacement release-attestation view.
    pub view: Option<ReleaseAttestationView>,
}

/// Builds valid [`ReleaseAttestationProductConstructorParams`].
#[must_use]
pub fn build_release_attestation_product_constructor_params(
    overrides: ReleaseAttestationProductConstructorParamsOverrides,
) -> ReleaseAttestationProductConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        ReleaseAttestationFormDescriptor::VerificationQuery { .. } => {
            ReleaseAttestationView::VerificationQuery(build_attestation_verification_query_view(
                AttestationVerificationQueryViewOverrides::default(),
            ))
        }
        ReleaseAttestationFormDescriptor::ValidatedAttestation { .. } => {
            ReleaseAttestationView::ValidatedAttestation(build_validated_release_attestation_view(
                ValidatedReleaseAttestationViewOverrides::default(),
            ))
        }
    });
    ReleaseAttestationProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`ReleaseAttestationProduct`] via [`ReleaseAttestationProduct::try_new`].
#[must_use]
pub fn build_release_attestation_product(
    overrides: ReleaseAttestationProductConstructorParamsOverrides,
) -> ReleaseAttestationProduct {
    ReleaseAttestationProduct::try_new(build_release_attestation_product_constructor_params(
        overrides,
    ))
    .expect("built ReleaseAttestationProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_release_attestation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeReleaseAttestationParamsOverrides {
    /// Optional replacement accepted release-attestation form descriptor.
    pub accepted_form: Option<ReleaseAttestationFormDescriptor>,
}

/// Builds valid [`DecodeReleaseAttestationParams`].
#[must_use]
pub fn build_decode_release_attestation_params(
    overrides: DecodeReleaseAttestationParamsOverrides,
) -> DecodeReleaseAttestationParams {
    DecodeReleaseAttestationParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
    }
}

/// Optional field overrides for [`build_escrow_provenance_product_constructor_params`] and [`build_escrow_provenance_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscrowProvenanceProductConstructorParamsOverrides {
    /// Optional replacement escrow provenance form descriptor.
    pub form_descriptor: Option<EscrowProvenanceFormDescriptor>,
    /// Optional replacement escrow provenance view.
    pub view: Option<EscrowProvenanceView>,
}

/// Builds valid [`EscrowProvenanceProductConstructorParams`].
#[must_use]
pub fn build_escrow_provenance_product_constructor_params(
    overrides: EscrowProvenanceProductConstructorParamsOverrides,
) -> EscrowProvenanceProductConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            ..
        } => {
            let validated_view = build_validated_release_attestation_view(
                ValidatedReleaseAttestationViewOverrides::default(),
            );
            let validated_attestation = build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id,
                        namespace,
                        scheme_policy,
                        commitment_scheme,
                    }),
                    view: Some(ReleaseAttestationView::ValidatedAttestation(validated_view)),
                },
            );
            EscrowProvenanceView::BindingInput(build_escrow_provenance_input_view(
                EscrowProvenanceInputViewOverrides {
                    validated_attestation: Some(validated_attestation),
                    ..EscrowProvenanceInputViewOverrides::default()
                },
            ))
        }
        EscrowProvenanceFormDescriptor::EscrowRecord { .. } => EscrowProvenanceView::EscrowRecord(
            build_escrow_provenance_record_view(EscrowProvenanceRecordViewOverrides::default()),
        ),
    });
    EscrowProvenanceProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`EscrowProvenanceProduct`] via [`EscrowProvenanceProduct::try_new`].
#[must_use]
pub fn build_escrow_provenance_product(
    overrides: EscrowProvenanceProductConstructorParamsOverrides,
) -> EscrowProvenanceProduct {
    EscrowProvenanceProduct::try_new(build_escrow_provenance_product_constructor_params(
        overrides,
    ))
    .expect("built EscrowProvenanceProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_escrow_provenance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeEscrowProvenanceParamsOverrides {
    /// Optional replacement accepted escrow provenance form descriptor.
    pub accepted_form: Option<EscrowProvenanceFormDescriptor>,
}

/// Builds valid [`DecodeEscrowProvenanceParams`].
#[must_use]
pub fn build_decode_escrow_provenance_params(
    overrides: DecodeEscrowProvenanceParamsOverrides,
) -> DecodeEscrowProvenanceParams {
    DecodeEscrowProvenanceParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
        ),
    }
}

/// Closed identifier naming every check enforced by [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestFormConformanceCheck {
    /// Persisted regression fixture replay ahead of seeded generation.
    RegressionFixtureReplay,
    /// Valid boundary product `decode_receipt` round-trip check.
    ValidFormRoundTrip,
    /// Deterministic canonical `V1` re-encoding byte-equality check.
    CanonicalReencodingDeterminism,
    /// Malformed boundary product `decode_receipt` refusal check.
    MalformedEncodingRefusal,
}

impl IngestFormConformanceCheck {
    /// Complete ordered array of all closed [`IngestFormConformanceCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::RegressionFixtureReplay,
        Self::ValidFormRoundTrip,
        Self::CanonicalReencodingDeterminism,
        Self::MalformedEncodingRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegressionFixtureReplay => "regression_fixture_replay",
            Self::ValidFormRoundTrip => "valid_form_round_trip",
            Self::CanonicalReencodingDeterminism => "canonical_reencoding_determinism",
            Self::MalformedEncodingRefusal => "malformed_encoding_refusal",
        }
    }
}

/// Closed product sample wrapped inside an [`IngestFormRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestFormProductSample {
    /// [`UpstreamTarballProduct`] fixture.
    UpstreamTarball(UpstreamTarballProduct),
    /// [`ReleaseAttestationProduct`] fixture.
    ReleaseAttestation(ReleaseAttestationProduct),
    /// [`EscrowProvenanceProduct`] fixture.
    EscrowProvenance(EscrowProvenanceProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestFormRegressionCase {
    /// Target [`IngestFormConformanceCheck`] governing expected round-trip vs refusal outcome.
    pub check: IngestFormConformanceCheck,
    /// Product wrapper fixture replayed under `check`.
    pub sample: IngestFormProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestFormConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestFormConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_ingest_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestFormConformanceParamsOverrides {
    /// Optional replacement `proptest` case count per form strategy.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`IngestFormConformanceParams`].
#[must_use]
pub fn build_ingest_form_conformance_params(
    overrides: IngestFormConformanceParamsOverrides,
) -> IngestFormConformanceParams {
    IngestFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides.seed.unwrap_or([0x49_u8; 32]),
    }
}

/// Persisted regression-replay payload for [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestFormConformancePayload {
    /// Persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<IngestFormRegressionCase>,
}

/// Optional field overrides for [`build_ingest_form_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestFormConformancePayloadOverrides {
    /// Optional replacement regression-case vector.
    pub regression_cases: Option<Vec<IngestFormRegressionCase>>,
}

/// Builds valid [`IngestFormConformancePayload`].
#[must_use]
pub fn build_ingest_form_conformance_payload(
    overrides: IngestFormConformancePayloadOverrides,
) -> IngestFormConformancePayload {
    IngestFormConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(persisted_ingest_form_regression_cases),
    }
}

/// Success return value of [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestFormConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary samples, and `proptest` cases verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_ingest_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestFormConformanceError {
    /// A valid-form sample failed `decode_receipt` or canonical re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`IngestFormConformanceCheck`].
        check: IngestFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: Box<IngestFormRegressionCase>,
        /// Underlying [`IngestDeclarationError`].
        error: IngestDeclarationError,
    },
    /// Re-encoding the decoded view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`IngestFormConformanceCheck`].
        check: IngestFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: Box<IngestFormRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly passed `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated [`IngestFormConformanceCheck`].
        check: IngestFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: Box<IngestFormRegressionCase>,
    },
}

impl Display for IngestFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "ingest form conformance check {} failed decode: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "ingest form conformance check {} produced non-deterministic re-encoding ({first_byte_length} vs {second_byte_length} bytes)",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => write!(
                f,
                "ingest form conformance check {} unexpectedly accepted a malformed encoding",
                check.name()
            ),
        }
    }
}

impl Error for IngestFormConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. } | Self::MalformedSampleAccepted { .. } => None,
        }
    }
}

/// Two-arm return type for [`super::run_ingest_declaration_form_conformance`].
pub type IngestFormConformanceReturn =
    Result<IngestFormConformanceSuccessReturn, IngestFormConformanceError>;
