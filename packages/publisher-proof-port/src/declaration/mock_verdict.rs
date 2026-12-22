//! Reusable `test-support` `Option`-override builders for verdict typed views, constructor/receipt parameters, and [`PublisherProofVerdictProduct`] in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use super::interface::{
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};
use super::interface_products::{
    PublisherProofVerdictConstructorParams, PublisherProofVerdictProduct,
    PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
    VerifiedMaintainerOauthVerdictView, VerifiedProvenanceVerdictView,
};
use super::mock::ALL_VERDICT_FORM_DESCRIPTORS;
use super::mock_products::{
    DEFAULT_EXPIRES_AT, DEFAULT_NAMESPACE, DEFAULT_PACKAGE_NAME, DEFAULT_REPOSITORY_URI,
    DEFAULT_VERIFIED_AT, default_principal_for_form,
};

/// Optional field overrides for [`build_verified_provenance_verdict_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedProvenanceVerdictViewOverrides {
    /// Optional replacement `purpose`.
    pub purpose: Option<PublisherProofPurpose>,
    /// Optional replacement `transparency_policy`.
    pub transparency_policy: Option<SigstoreTransparencyPolicy>,
    /// Optional replacement `authority_posture`.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement `proof_class`.
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement `claimant_principal`.
    pub claimant_principal: Option<PrincipalId>,
    /// Optional replacement `package_namespace`.
    pub package_namespace: Option<String>,
    /// Optional replacement `package_name`.
    pub package_name: Option<String>,
    /// Optional replacement `claim_set_root`.
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement `covered_version_count`.
    pub covered_version_count: Option<u32>,
    /// Optional replacement `upstream_attestation_presence`.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement `verified_repository_uri`.
    pub verified_repository_uri: Option<String>,
    /// Optional replacement `sigstore_bundle_digest`.
    pub sigstore_bundle_digest: Option<CtMerkle512Root>,
    /// Optional replacement `verified_at_unix_seconds`.
    pub verified_at_unix_seconds: Option<u64>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`VerifiedProvenanceVerdictView`] aligned with `purpose`.
#[must_use]
pub fn build_verified_provenance_verdict_view(
    overrides: VerifiedProvenanceVerdictViewOverrides,
) -> VerifiedProvenanceVerdictView {
    let purpose = overrides
        .purpose
        .unwrap_or(PublisherProofPurpose::ExplicitPublishing);
    VerifiedProvenanceVerdictView {
        purpose,
        transparency_policy: overrides
            .transparency_policy
            .unwrap_or(SigstoreTransparencyPolicy::FulcioAndRekorVerified),
        authority_posture: overrides
            .authority_posture
            .unwrap_or_else(|| purpose.required_authority_posture()),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        claimant_principal: overrides
            .claimant_principal
            .unwrap_or_else(|| default_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        package_namespace: overrides
            .package_namespace
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
        package_name: overrides
            .package_name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x51_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        covered_version_count: overrides.covered_version_count.unwrap_or(1),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement),
        verified_repository_uri: overrides
            .verified_repository_uri
            .unwrap_or_else(|| DEFAULT_REPOSITORY_URI.to_owned()),
        sigstore_bundle_digest: overrides.sigstore_bundle_digest.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x52_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        verified_at_unix_seconds: overrides
            .verified_at_unix_seconds
            .unwrap_or(DEFAULT_VERIFIED_AT),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT),
    }
}

/// Optional field overrides for [`build_verified_maintainer_oauth_verdict_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedMaintainerOauthVerdictViewOverrides {
    /// Optional replacement `purpose`.
    pub purpose: Option<PublisherProofPurpose>,
    /// Optional replacement `authority_posture`.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement `proof_class`.
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement `claimant_principal`.
    pub claimant_principal: Option<PrincipalId>,
    /// Optional replacement `package_namespace`.
    pub package_namespace: Option<String>,
    /// Optional replacement `package_name`.
    pub package_name: Option<String>,
    /// Optional replacement `claim_set_root`.
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement `covered_version_count`.
    pub covered_version_count: Option<u32>,
    /// Optional replacement `upstream_attestation_presence`.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement `maintainer_verification_digest`.
    pub maintainer_verification_digest: Option<CtMerkle512Root>,
    /// Optional replacement `verified_at_unix_seconds`.
    pub verified_at_unix_seconds: Option<u64>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`VerifiedMaintainerOauthVerdictView`] aligned with `purpose`.
#[must_use]
pub fn build_verified_maintainer_oauth_verdict_view(
    overrides: VerifiedMaintainerOauthVerdictViewOverrides,
) -> VerifiedMaintainerOauthVerdictView {
    let purpose = overrides
        .purpose
        .unwrap_or(PublisherProofPurpose::EscrowClaim);
    VerifiedMaintainerOauthVerdictView {
        purpose,
        authority_posture: overrides
            .authority_posture
            .unwrap_or_else(|| purpose.required_authority_posture()),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::MaintainerOauth),
        claimant_principal: overrides
            .claimant_principal
            .unwrap_or_else(|| default_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        package_namespace: overrides
            .package_namespace
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
        package_name: overrides
            .package_name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x61_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        covered_version_count: overrides.covered_version_count.unwrap_or(1),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::RecordedAbsence),
        maintainer_verification_digest: overrides.maintainer_verification_digest.unwrap_or_else(
            || {
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some([0x62_u8; MERKLE_ROOT_BYTE_LENGTH]),
                })
            },
        ),
        verified_at_unix_seconds: overrides
            .verified_at_unix_seconds
            .unwrap_or(DEFAULT_VERIFIED_AT),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT),
    }
}

/// Optional field overrides for [`build_publisher_proof_verdict_constructor_params`] and [`build_publisher_proof_verdict_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofVerdictConstructorParamsOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<PublisherProofVerdictFormDescriptor>,
    /// Optional replacement `view`.
    pub view: Option<PublisherProofVerdictView>,
}

/// Builds valid [`PublisherProofVerdictConstructorParams`], aligning defaults to either supplied field.
#[must_use]
pub fn build_publisher_proof_verdict_constructor_params(
    overrides: PublisherProofVerdictConstructorParamsOverrides,
) -> PublisherProofVerdictConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => PublisherProofVerdictConstructorParams {
            form_descriptor,
            view,
        },
        (None, Some(view)) => PublisherProofVerdictConstructorParams {
            form_descriptor: view.form_descriptor(),
            view,
        },
        (Some(form_descriptor), None) => {
            let view = match form_descriptor {
                PublisherProofVerdictFormDescriptor::Provenance {
                    purpose,
                    principal_form,
                    transparency_policy,
                } => PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                    VerifiedProvenanceVerdictViewOverrides {
                        purpose: Some(purpose),
                        transparency_policy: Some(transparency_policy),
                        claimant_principal: Some(default_principal_for_form(principal_form)),
                        ..Default::default()
                    },
                )),
                PublisherProofVerdictFormDescriptor::MaintainerOauth {
                    purpose,
                    principal_form,
                } => PublisherProofVerdictView::MaintainerOauth(
                    build_verified_maintainer_oauth_verdict_view(
                        VerifiedMaintainerOauthVerdictViewOverrides {
                            purpose: Some(purpose),
                            claimant_principal: Some(default_principal_for_form(principal_form)),
                            ..Default::default()
                        },
                    ),
                ),
            };
            PublisherProofVerdictConstructorParams {
                form_descriptor,
                view,
            }
        }
        (None, None) => {
            let form_descriptor = ALL_VERDICT_FORM_DESCRIPTORS[0];
            let view =
                PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                    VerifiedProvenanceVerdictViewOverrides::default(),
                ));
            PublisherProofVerdictConstructorParams {
                form_descriptor,
                view,
            }
        }
    }
}

/// Builds a validated [`PublisherProofVerdictProduct`] via [`PublisherProofVerdictProduct::try_new`].
#[must_use]
pub fn build_publisher_proof_verdict_product(
    overrides: PublisherProofVerdictConstructorParamsOverrides,
) -> PublisherProofVerdictProduct {
    PublisherProofVerdictProduct::try_new(build_publisher_proof_verdict_constructor_params(
        overrides,
    ))
    .expect("built PublisherProofVerdictConstructorParams satisfy verdict invariants")
}

/// Wraps caller-supplied raw bytes directly into [`PublisherProofVerdictProduct`] for malformed-encoding and fuzz testing.
#[must_use]
pub fn build_publisher_proof_verdict_product_from_bytes(
    form_descriptor: PublisherProofVerdictFormDescriptor,
    encoding: Vec<u8>,
) -> PublisherProofVerdictProduct {
    PublisherProofVerdictProduct {
        form_descriptor,
        encoding,
    }
}

/// Optional field overrides for [`build_publisher_proof_verdict_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofVerdictReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<PublisherProofVerdictFormDescriptor>,
}

/// Builds valid [`PublisherProofVerdictReceiptParams`].
#[must_use]
pub fn build_publisher_proof_verdict_receipt_params(
    overrides: PublisherProofVerdictReceiptParamsOverrides,
) -> PublisherProofVerdictReceiptParams {
    PublisherProofVerdictReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ALL_VERDICT_FORM_DESCRIPTORS[0]),
    }
}
