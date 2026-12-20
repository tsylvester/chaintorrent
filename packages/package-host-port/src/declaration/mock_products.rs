//! `test-support` builders for boundary products and conformance runner types in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, ClientEvidenceAliasView,
    DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams, DecodePortablePackumentParams,
    DistTagsTrustClass, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryView, MetadataStorePolicy,
    PackageHostAuthorityScope, PackageHostDeclarationError, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView, UpstreamRegistryAvailability,
};
use super::mock_values::{
    PreParseRequestCeilingConstructorParamsOverrides, build_pre_parse_request_ceiling,
};
use super::mock_views::{
    AliasLookupQueryViewOverrides, AssembledPackumentViewOverrides,
    LoopbackInboundRequestViewOverrides, PackumentSynthesisInputViewOverrides,
    build_alias_lookup_query_view, build_assembled_packument_view,
    build_loopback_inbound_request_view, build_packument_synthesis_input_view,
};

/// Optional field overrides for [`build_loopback_registry_product_constructor_params`] and [`build_loopback_registry_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopbackRegistryProductConstructorParamsOverrides {
    /// Optional replacement loopback form descriptor.
    pub form_descriptor: Option<LoopbackRegistryFormDescriptor>,
    /// Optional replacement loopback view.
    pub view: Option<LoopbackRegistryView>,
}

/// Builds valid [`LoopbackRegistryProductConstructorParams`].
#[must_use]
pub fn build_loopback_registry_product_constructor_params(
    overrides: LoopbackRegistryProductConstructorParamsOverrides,
) -> LoopbackRegistryProductConstructorParams {
    let form_descriptor = overrides.form_descriptor.unwrap_or_else(|| {
        LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides::default(),
            ),
        }
    });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        LoopbackRegistryFormDescriptor::InboundRequest { .. } => {
            LoopbackRegistryView::InboundRequest(build_loopback_inbound_request_view(
                LoopbackInboundRequestViewOverrides::default(),
            ))
        }
        LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace,
            authority_scope,
        } => LoopbackRegistryView::OutboundResponse(
            super::interface::LoopbackOutboundResponseView::ReadinessAck {
                namespace,
                authority_scope,
            },
        ),
    });
    LoopbackRegistryProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`LoopbackRegistryProduct`] via [`LoopbackRegistryProduct::try_new`].
#[must_use]
pub fn build_loopback_registry_product(
    overrides: LoopbackRegistryProductConstructorParamsOverrides,
) -> LoopbackRegistryProduct {
    LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
        overrides,
    ))
    .expect("built LoopbackRegistryProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_loopback_registry_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeLoopbackRegistryParamsOverrides {
    /// Optional replacement accepted loopback form descriptor.
    pub accepted_form: Option<LoopbackRegistryFormDescriptor>,
}

/// Builds valid [`DecodeLoopbackRegistryParams`].
#[must_use]
pub fn build_decode_loopback_registry_params(
    overrides: DecodeLoopbackRegistryParamsOverrides,
) -> DecodeLoopbackRegistryParams {
    DecodeLoopbackRegistryParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides::default(),
                ),
            }
        }),
    }
}

/// Optional field overrides for [`build_client_evidence_alias_product_constructor_params`] and [`build_client_evidence_alias_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientEvidenceAliasProductConstructorParamsOverrides {
    /// Optional replacement alias form descriptor.
    pub form_descriptor: Option<ClientEvidenceAliasFormDescriptor>,
    /// Optional replacement alias view.
    pub view: Option<ClientEvidenceAliasView>,
}

/// Builds valid [`ClientEvidenceAliasProductConstructorParams`].
#[must_use]
pub fn build_client_evidence_alias_product_constructor_params(
    overrides: ClientEvidenceAliasProductConstructorParamsOverrides,
) -> ClientEvidenceAliasProductConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        ClientEvidenceAliasFormDescriptor::LookupQuery { .. } => {
            ClientEvidenceAliasView::LookupQuery(build_alias_lookup_query_view(
                AliasLookupQueryViewOverrides::default(),
            ))
        }
        ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. } => {
            ClientEvidenceAliasView::ResolutionRecord(
                super::interface::AliasResolutionRecordView::AbsentFromLedger {
                    alias_key: super::mock_values::build_package_alias_key(
                        super::mock_values::ValidatedPackageAliasKeyParamsOverrides::default(),
                    ),
                },
            )
        }
    });
    ClientEvidenceAliasProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`ClientEvidenceAliasProduct`] via [`ClientEvidenceAliasProduct::try_new`].
#[must_use]
pub fn build_client_evidence_alias_product(
    overrides: ClientEvidenceAliasProductConstructorParamsOverrides,
) -> ClientEvidenceAliasProduct {
    ClientEvidenceAliasProduct::try_new(build_client_evidence_alias_product_constructor_params(
        overrides,
    ))
    .expect("built ClientEvidenceAliasProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_client_evidence_alias_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeClientEvidenceAliasParamsOverrides {
    /// Optional replacement accepted alias form descriptor.
    pub accepted_form: Option<ClientEvidenceAliasFormDescriptor>,
}

/// Builds valid [`DecodeClientEvidenceAliasParams`].
#[must_use]
pub fn build_decode_client_evidence_alias_params(
    overrides: DecodeClientEvidenceAliasParamsOverrides,
) -> DecodeClientEvidenceAliasParams {
    DecodeClientEvidenceAliasParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
    }
}

/// Optional field overrides for [`build_portable_packument_product_constructor_params`] and [`build_portable_packument_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortablePackumentProductConstructorParamsOverrides {
    /// Optional replacement packument form descriptor.
    pub form_descriptor: Option<PortablePackumentFormDescriptor>,
    /// Optional replacement packument view.
    pub view: Option<PortablePackumentView>,
}

/// Builds valid [`PortablePackumentProductConstructorParams`].
#[must_use]
pub fn build_portable_packument_product_constructor_params(
    overrides: PortablePackumentProductConstructorParamsOverrides,
) -> PortablePackumentProductConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            });
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        PortablePackumentFormDescriptor::SynthesisInput { .. } => {
            PortablePackumentView::SynthesisInput(build_packument_synthesis_input_view(
                PackumentSynthesisInputViewOverrides::default(),
            ))
        }
        PortablePackumentFormDescriptor::AssembledPackument { .. } => {
            PortablePackumentView::AssembledPackument(build_assembled_packument_view(
                AssembledPackumentViewOverrides::default(),
            ))
        }
    });
    PortablePackumentProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid [`PortablePackumentProduct`] via [`PortablePackumentProduct::try_new`].
#[must_use]
pub fn build_portable_packument_product(
    overrides: PortablePackumentProductConstructorParamsOverrides,
) -> PortablePackumentProduct {
    PortablePackumentProduct::try_new(build_portable_packument_product_constructor_params(
        overrides,
    ))
    .expect("built PortablePackumentProductConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_decode_portable_packument_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePortablePackumentParamsOverrides {
    /// Optional replacement accepted packument form descriptor.
    pub accepted_form: Option<PortablePackumentFormDescriptor>,
}

/// Builds valid [`DecodePortablePackumentParams`].
#[must_use]
pub fn build_decode_portable_packument_params(
    overrides: DecodePortablePackumentParamsOverrides,
) -> DecodePortablePackumentParams {
    DecodePortablePackumentParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
    }
}

/// Closed identifier naming every check enforced by [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostFormConformanceCheck {
    /// Persisted regression fixture replay ahead of seeded generation.
    RegressionFixtureReplay,
    /// Valid boundary product `decode_receipt` round-trip check.
    ValidFormRoundTrip,
    /// Deterministic canonical `V1` re-encoding byte-equality check.
    CanonicalReencodingDeterminism,
    /// Malformed boundary product `decode_receipt` refusal check.
    MalformedEncodingRefusal,
}

impl PackageHostFormConformanceCheck {
    /// Complete ordered array of all closed [`PackageHostFormConformanceCheck`] variants.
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

/// Closed product sample wrapped inside a [`PackageHostFormRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostFormProductSample {
    /// [`LoopbackRegistryProduct`] fixture.
    LoopbackRegistry(LoopbackRegistryProduct),
    /// [`ClientEvidenceAliasProduct`] fixture.
    ClientEvidenceAlias(ClientEvidenceAliasProduct),
    /// [`PortablePackumentProduct`] fixture.
    PortablePackument(PortablePackumentProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostFormRegressionCase {
    /// Target [`PackageHostFormConformanceCheck`] governing expected round-trip vs refusal outcome.
    pub check: PackageHostFormConformanceCheck,
    /// Product wrapper fixture replayed under `check`.
    pub sample: PackageHostFormProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageHostFormConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageHostFormConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostFormConformancePayload {
    /// Persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<PackageHostFormRegressionCase>,
}

/// Success return value of [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageHostFormConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary samples, and `proptest` cases verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_package_host_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostFormConformanceError {
    /// A valid-form sample failed `decode_receipt` or canonical re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`PackageHostFormConformanceCheck`].
        check: PackageHostFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: PackageHostFormRegressionCase,
        /// Underlying [`PackageHostDeclarationError`].
        error: PackageHostDeclarationError,
    },
    /// Re-encoding the decoded view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`PackageHostFormConformanceCheck`].
        check: PackageHostFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: PackageHostFormRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly passed `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated [`PackageHostFormConformanceCheck`].
        check: PackageHostFormConformanceCheck,
        /// Shrunk or replayed failing regression case.
        minimized_regression: PackageHostFormRegressionCase,
    },
}

impl Display for PackageHostFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "package-host form conformance check {} failed decode: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => {
                write!(
                    f,
                    "package-host form conformance check {} observed non-deterministic re-encoding ({first_byte_length} bytes vs {second_byte_length} bytes)",
                    check.name()
                )
            }
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "package-host form conformance check {} accepted malformed encoding",
                    check.name()
                )
            }
        }
    }
}

impl Error for PackageHostFormConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. } | Self::MalformedSampleAccepted { .. } => None,
        }
    }
}

/// Two-arm return type for [`super::run_package_host_declaration_form_conformance`].
pub type PackageHostFormConformanceReturn =
    Result<PackageHostFormConformanceSuccessReturn, PackageHostFormConformanceError>;

/// Optional field overrides for [`build_package_host_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackageHostFormConformanceParamsOverrides {
    /// Optional replacement `proptest` sample count per descriptor strategy.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`PackageHostFormConformanceParams`].
#[must_use]
pub fn build_package_host_form_conformance_params(
    overrides: PackageHostFormConformanceParamsOverrides,
) -> PackageHostFormConformanceParams {
    PackageHostFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides.seed.unwrap_or([0x42_u8; 32]),
    }
}

/// Optional field overrides for [`build_package_host_form_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostFormConformancePayloadOverrides {
    /// Optional replacement persisted regression fixtures.
    pub regression_cases: Option<Vec<PackageHostFormRegressionCase>>,
}

/// Builds valid [`PackageHostFormConformancePayload`].
#[must_use]
pub fn build_package_host_form_conformance_payload(
    overrides: PackageHostFormConformancePayloadOverrides,
) -> PackageHostFormConformancePayload {
    PackageHostFormConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(super::mock_conformance::persisted_package_host_form_regression_cases),
    }
}
