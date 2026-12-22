//! Reusable `test-support` `Option`-override builders for evidence typed views, constructor/receipt/digest parameters, and [`PublisherProofEvidenceProduct`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use super::interface::{
    OAuthProviderScope, PublisherProofEvidenceFormDescriptor, PublisherProofPurpose,
    SigstoreTransparencyPolicy,
};
use super::interface_products::{
    MaintainerOauthEvidenceView, PublisherProofEvidenceConstructorParams,
    PublisherProofEvidenceKeyedDigestParams, PublisherProofEvidenceProduct,
    PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView,
    SigstoreProvenanceEvidenceView,
};
use super::mock::ALL_EVIDENCE_FORM_DESCRIPTORS;

pub(super) const DEFAULT_NAMESPACE: &str = "npm";
pub(super) const DEFAULT_PACKAGE_NAME: &str = "@chaintorrent/publisher-pkg";
pub(super) const DEFAULT_REPOSITORY_URI: &str = "https://github.com/chaintorrent/publisher-pkg";
pub(super) const DEFAULT_PRESENTED_AT: u64 = 1_700_000_100;
pub(super) const DEFAULT_VERIFIED_AT: u64 = 1_700_000_200;
pub(super) const DEFAULT_EXPIRES_AT: u64 = 1_700_003_800;

pub(super) fn default_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    ProtocolBytes64PrincipalView {
                        bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                    },
                )),
            })
        }
    }
}

pub(super) fn default_oauth_token_secret(bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        }),
        secret_bytes: Some(bytes),
    })
}

/// Optional field overrides for [`build_sigstore_provenance_evidence_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigstoreProvenanceEvidenceViewOverrides {
    /// Optional replacement `purpose`.
    pub purpose: Option<PublisherProofPurpose>,
    /// Optional replacement `transparency_policy`.
    pub transparency_policy: Option<SigstoreTransparencyPolicy>,
    /// Optional replacement `claimant_principal`.
    pub claimant_principal: Option<PrincipalId>,
    /// Optional replacement `package_namespace`.
    pub package_namespace: Option<String>,
    /// Optional replacement `package_name`.
    pub package_name: Option<String>,
    /// Optional replacement `target_version_range_digest`.
    pub target_version_range_digest: Option<CtMerkle512Root>,
    /// Optional replacement `upstream_attestation_presence`.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement `sigstore_signature_scheme`.
    pub sigstore_signature_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `sigstore_bundle_bytes`.
    pub sigstore_bundle_bytes: Option<Vec<u8>>,
    /// Optional replacement `repository_uri`.
    pub repository_uri: Option<String>,
    /// Optional replacement `github_oauth_token`.
    pub github_oauth_token: Option<SecretWrapper>,
    /// Optional replacement `presented_at_unix_seconds`.
    pub presented_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`SigstoreProvenanceEvidenceView`].
#[must_use]
pub fn build_sigstore_provenance_evidence_view(
    overrides: SigstoreProvenanceEvidenceViewOverrides,
) -> SigstoreProvenanceEvidenceView {
    SigstoreProvenanceEvidenceView {
        purpose: overrides
            .purpose
            .unwrap_or(PublisherProofPurpose::ExplicitPublishing),
        transparency_policy: overrides
            .transparency_policy
            .unwrap_or(SigstoreTransparencyPolicy::FulcioAndRekorVerified),
        claimant_principal: overrides
            .claimant_principal
            .unwrap_or_else(|| default_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        package_namespace: overrides
            .package_namespace
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
        package_name: overrides
            .package_name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
        target_version_range_digest: overrides.target_version_range_digest.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement),
        sigstore_signature_scheme: overrides
            .sigstore_signature_scheme
            .unwrap_or(SignatureSchemeId::EcdsaP256),
        sigstore_bundle_bytes: overrides
            .sigstore_bundle_bytes
            .unwrap_or_else(|| vec![0xA1_u8; 48]),
        repository_uri: overrides
            .repository_uri
            .unwrap_or_else(|| DEFAULT_REPOSITORY_URI.to_owned()),
        github_oauth_token: overrides.github_oauth_token.unwrap_or_else(|| {
            default_oauth_token_secret(b"gho_test_token_provenance_01".to_vec())
        }),
        presented_at_unix_seconds: overrides
            .presented_at_unix_seconds
            .unwrap_or(DEFAULT_PRESENTED_AT),
    }
}

/// Optional field overrides for [`build_maintainer_oauth_evidence_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintainerOauthEvidenceViewOverrides {
    /// Optional replacement `purpose`.
    pub purpose: Option<PublisherProofPurpose>,
    /// Optional replacement `claimant_principal`.
    pub claimant_principal: Option<PrincipalId>,
    /// Optional replacement `package_namespace`.
    pub package_namespace: Option<String>,
    /// Optional replacement `package_name`.
    pub package_name: Option<String>,
    /// Optional replacement `target_version_range_digest`.
    pub target_version_range_digest: Option<CtMerkle512Root>,
    /// Optional replacement `upstream_attestation_presence`.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement `oauth_provider_scope`.
    pub oauth_provider_scope: Option<OAuthProviderScope>,
    /// Optional replacement `maintainer_oauth_token`.
    pub maintainer_oauth_token: Option<SecretWrapper>,
    /// Optional replacement `presented_at_unix_seconds`.
    pub presented_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`MaintainerOauthEvidenceView`].
#[must_use]
pub fn build_maintainer_oauth_evidence_view(
    overrides: MaintainerOauthEvidenceViewOverrides,
) -> MaintainerOauthEvidenceView {
    MaintainerOauthEvidenceView {
        purpose: overrides
            .purpose
            .unwrap_or(PublisherProofPurpose::EscrowClaim),
        claimant_principal: overrides
            .claimant_principal
            .unwrap_or_else(|| default_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        package_namespace: overrides
            .package_namespace
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
        package_name: overrides
            .package_name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
        target_version_range_digest: overrides.target_version_range_digest.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x32_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::RecordedAbsence),
        oauth_provider_scope: overrides
            .oauth_provider_scope
            .unwrap_or(OAuthProviderScope::NpmMaintainerListing),
        maintainer_oauth_token: overrides.maintainer_oauth_token.unwrap_or_else(|| {
            default_oauth_token_secret(b"npm_test_token_maintainer_01".to_vec())
        }),
        presented_at_unix_seconds: overrides
            .presented_at_unix_seconds
            .unwrap_or(DEFAULT_PRESENTED_AT),
    }
}

/// Optional field overrides for [`build_publisher_proof_evidence_constructor_params`] and [`build_publisher_proof_evidence_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofEvidenceConstructorParamsOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<PublisherProofEvidenceFormDescriptor>,
    /// Optional replacement `view`.
    pub view: Option<PublisherProofEvidenceView>,
}

/// Builds valid [`PublisherProofEvidenceConstructorParams`], aligning defaults to either supplied field.
#[must_use]
pub fn build_publisher_proof_evidence_constructor_params(
    overrides: PublisherProofEvidenceConstructorParamsOverrides,
) -> PublisherProofEvidenceConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => PublisherProofEvidenceConstructorParams {
            form_descriptor,
            view,
        },
        (None, Some(view)) => PublisherProofEvidenceConstructorParams {
            form_descriptor: view.form_descriptor(),
            view,
        },
        (Some(form_descriptor), None) => {
            let view = match form_descriptor {
                PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                    purpose,
                    principal_form,
                    transparency_policy,
                } => PublisherProofEvidenceView::SigstoreProvenance(
                    build_sigstore_provenance_evidence_view(
                        SigstoreProvenanceEvidenceViewOverrides {
                            purpose: Some(purpose),
                            transparency_policy: Some(transparency_policy),
                            claimant_principal: Some(default_principal_for_form(principal_form)),
                            ..Default::default()
                        },
                    ),
                ),
                PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose,
                    principal_form,
                } => PublisherProofEvidenceView::MaintainerOauth(
                    build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
                        purpose: Some(purpose),
                        claimant_principal: Some(default_principal_for_form(principal_form)),
                        ..Default::default()
                    }),
                ),
            };
            PublisherProofEvidenceConstructorParams {
                form_descriptor,
                view,
            }
        }
        (None, None) => {
            let form_descriptor = ALL_EVIDENCE_FORM_DESCRIPTORS[0];
            let view = PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(
                    SigstoreProvenanceEvidenceViewOverrides::default(),
                ),
            );
            PublisherProofEvidenceConstructorParams {
                form_descriptor,
                view,
            }
        }
    }
}

/// Builds a validated [`PublisherProofEvidenceProduct`] via [`PublisherProofEvidenceProduct::try_new`].
#[must_use]
pub fn build_publisher_proof_evidence_product(
    overrides: PublisherProofEvidenceConstructorParamsOverrides,
) -> PublisherProofEvidenceProduct {
    PublisherProofEvidenceProduct::try_new(build_publisher_proof_evidence_constructor_params(
        overrides,
    ))
    .expect("built PublisherProofEvidenceConstructorParams satisfy evidence invariants")
}

/// Wraps a caller-supplied [`SecretWrapper`] directly into [`PublisherProofEvidenceProduct`] for malformed-encoding and fuzz testing.
#[must_use]
pub fn build_publisher_proof_evidence_product_from_secret(
    form_descriptor: PublisherProofEvidenceFormDescriptor,
    encoding: SecretWrapper,
) -> PublisherProofEvidenceProduct {
    PublisherProofEvidenceProduct {
        form_descriptor,
        encoding,
    }
}

/// Optional field overrides for [`build_publisher_proof_evidence_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofEvidenceReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<PublisherProofEvidenceFormDescriptor>,
}

/// Builds valid [`PublisherProofEvidenceReceiptParams`].
#[must_use]
pub fn build_publisher_proof_evidence_receipt_params(
    overrides: PublisherProofEvidenceReceiptParamsOverrides,
) -> PublisherProofEvidenceReceiptParams {
    PublisherProofEvidenceReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ALL_EVIDENCE_FORM_DESCRIPTORS[0]),
    }
}

/// Empty overrides marker for [`build_publisher_proof_evidence_keyed_digest_params`] whose borrowed slices are handed as leading parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofEvidenceKeyedDigestParamsOverrides;

/// Builds [`PublisherProofEvidenceKeyedDigestParams`] taking handed `digest_key` and `context` borrows ahead of overrides.
#[must_use]
pub fn build_publisher_proof_evidence_keyed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: PublisherProofEvidenceKeyedDigestParamsOverrides,
) -> PublisherProofEvidenceKeyedDigestParams<'a> {
    PublisherProofEvidenceKeyedDigestParams {
        digest_key,
        context,
    }
}
