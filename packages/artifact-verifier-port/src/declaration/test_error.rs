//! Unit tests for `ArtifactVerifierDeclarationError` `Display` and `std::error::Error::source` in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::key_commitment::KeyCommitmentError;

use super::{ArtifactVerifierDeclarationError, ArtifactVerifierDomain};

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-ERROR-DISPLAY-AND-SOURCE-DELEGATE, BRANCH-ERROR-DISPLAY-AND-SOURCE-LOCAL
/// Contract: ArtifactVerifierDeclarationError::fmt writes secret-free diagnostics and std::error::Error::source delegates solely on the 5 upstream wrapper variants while returning None on all local variants.
/// Arrange: all 5 delegated upstream error variants and representative local error variants.
/// Act: format each with Display and downcast std::error::Error::source() on each variant.
/// Assert: delegated variants expose Some(source) downcasting to the exact inner error type; local variants expose None and non-empty Display diagnostics.
#[test]
fn declaration_error_display_and_source_delegate_exclusively_on_upstream_variants() {
    // Arrange
    let secret_err =
        ArtifactVerifierDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let single_use_err = ArtifactVerifierDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::ZeroDeclaredByteLength,
    );
    let idemp_err = ArtifactVerifierDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::ZeroCorrelationId,
    );
    let dep_err = ArtifactVerifierDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let kc_err =
        ArtifactVerifierDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding);
    let local_errors = [
        ArtifactVerifierDeclarationError::EmptyProductEncoding,
        ArtifactVerifierDeclarationError::UnknownIdentifierName {
            domain: ArtifactVerifierDomain::MemberIdentifier,
            unrecognized_name: "bogus".to_owned(),
        },
        ArtifactVerifierDeclarationError::UnknownWireCode {
            domain: ArtifactVerifierDomain::TargetOs,
            wire_code: 99,
        },
        ArtifactVerifierDeclarationError::RevokedSignerInVerifiedAttestation,
        ArtifactVerifierDeclarationError::NonCanonicalOutputInheritance,
    ];

    // Act
    let secret_src = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let single_use_src = single_use_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let idemp_src = idemp_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let dep_src = dep_err
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let kc_src = kc_err
        .source()
        .and_then(|s| s.downcast_ref::<KeyCommitmentError>());
    let delegated_displays: Vec<String> =
        [&secret_err, &single_use_err, &idemp_err, &dep_err, &kc_err]
            .into_iter()
            .map(ToString::to_string)
            .collect();
    let local_results: Vec<(bool, String)> = local_errors
        .iter()
        .map(|err| (err.source().is_none(), err.to_string()))
        .collect();

    // Assert
    assert_eq!(secret_src, Some(&SecretWrapperError::EmptyDigestKey));
    assert_eq!(
        single_use_src,
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        idemp_src,
        Some(&IdempotencyPrimitiveError::ZeroCorrelationId)
    );
    assert_eq!(
        dep_src,
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(kc_src, Some(&KeyCommitmentError::EmptyProductEncoding));
    for rendered in delegated_displays {
        assert!(!rendered.is_empty());
    }
    for (has_no_source, rendered) in local_results {
        assert!(has_no_source);
        assert!(!rendered.is_empty());
    }
} // declaration_error_display_and_source_delegate_exclusively_on_upstream_variants
