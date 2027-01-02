//! Unit tests covering secret-free `Display` and `std::error::Error::source` across every variant of [`ClaimVerifierSubstituteConfigError`], [`ClaimVerifierSubstituteError`], and [`ClaimVerifierPortContractError`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    IntentAndVoucherFormsError, build_caip2_chain_id,
};
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};

use crate::acceptance::ClaimVerifierKeyRole;
use crate::call::{ClaimVerifierConsumerContractError, ClaimVerifierConsumerContractSection};
use crate::declaration::{
    ClaimVerifierDeclarationError, ClaimVerifierIdentifier, ClaimVerifierOperationKind,
    VerifierKeyFormDescriptor, VerifierKeyStatus,
    VoucherDeduplicationIdentityConstructorParamsOverrides, build_voucher_deduplication_identity,
};
use crate::error::{ClaimVerifierErrorOverrides, build_claim_verifier_error};

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierPortContractError,
    ClaimVerifierPortContractSection, ClaimVerifierSubstituteConfigError,
    ClaimVerifierSubstituteError,
};

/// Covers: PC-06@v2, PC-07@v2, BRANCH-PORT-SUBSTITUTE-ERRORS-DISPLAY-AND-SOURCE@v2
/// Contract: every variant of ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteError, and ClaimVerifierPortContractError formats non-empty secret-free Display text and returns Some from Error::source solely on wrapped error variants.
/// Arrange: exhaustive arrays enumerating every variant of all three error enums with expected has_source flags.
/// Act: format Display and inspect Error::source on every variant across all three enums.
/// Assert: every variant produces non-empty Display text and Error::source().is_some() matches its exact wrapped-vs-leaf classification.
#[test]
fn all_substitute_and_contract_errors_format_display_and_delegate_source() {
    // Arrange
    let key_id = [0x11_u8; BYTES64_IDENTIFIER_BYTES];
    let chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let dedup = build_voucher_deduplication_identity(
        VoucherDeduplicationIdentityConstructorParamsOverrides::default(),
    );

    let config_cases: Vec<(ClaimVerifierSubstituteConfigError, bool)> = vec![
        (
            ClaimVerifierSubstituteConfigError::SignatureSchemeMismatch {
                missing_schemes: BTreeSet::from([SignatureSchemeId::Ed25519]),
                unexpected_schemes: BTreeSet::from([SignatureSchemeId::MlDsa65]),
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::ZeroInitialVoucherNonce,
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::NamespacePrincipalMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::CalldataKeyIdMismatch,
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::CalldataKeySchemeMismatch {
                record_scheme: SignatureSchemeId::MlDsa87,
                calldata_scheme: SignatureSchemeId::Ed25519,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::InvalidSigningSecretForm {
                form_descriptor: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 16,
                },
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget {
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::PredecessorKeyNotActive {
                status: VerifierKeyStatus::Revoked,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::ReplacementKeyScopeMismatch,
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::ReplacementKeyNotActive {
                status: VerifierKeyStatus::Rotated,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::ReplacementKeyFormMismatch {
                expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::CoveredRecordCountOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: 4_096,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::EmptyAdmittedProofClasses,
            false,
        ),
        (
            ClaimVerifierSubstituteConfigError::DeclarationEnvelope(
                ClaimVerifierDeclarationError::ZeroVerifierKeyId,
            ),
            true,
        ),
        (
            ClaimVerifierSubstituteConfigError::SingleUseWrapper(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            true,
        ),
    ];

    let sub_cases: Vec<(ClaimVerifierSubstituteError, bool)> = vec![
        (ClaimVerifierSubstituteError::TransportTimeout, false),
        (ClaimVerifierSubstituteError::EndpointUnavailable, false),
        (ClaimVerifierSubstituteError::RateLimited, false),
        (ClaimVerifierSubstituteError::TlsHandshakeRefused, false),
        (
            ClaimVerifierSubstituteError::TlsProfileDecode(
                KeyCommitmentError::ZeroRttEarlyDataEnabled,
            ),
            true,
        ),
        (
            ClaimVerifierSubstituteError::UpstreamTargetIneligible,
            false,
        ),
        (
            ClaimVerifierSubstituteError::CoveredRecordLimitExceeded {
                available_records: 100,
                max_records: 16,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::ProofVerificationRejected,
            false,
        ),
        (
            ClaimVerifierSubstituteError::NoActiveSigningKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            },
            false,
        ),
        (ClaimVerifierSubstituteError::VoucherNonceExhausted, false),
        (ClaimVerifierSubstituteError::NoMatchingVerifierKeys, false),
        (
            ClaimVerifierSubstituteError::MatchedVerifierKeysLimitExceeded {
                available_keys: 4,
                max_keys: 2,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::VoucherChainIdMismatch {
                expected_chain_id: chain_id.clone(),
                actual_chain_id: chain_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::UnadmittedVoucherProofClass {
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::UnregisteredVerifierKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::CalldataKeyCommitmentMismatch {
                key_role: ClaimVerifierKeyRole::DualClassical,
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::SignatureVerificationFailed {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::RevokedVerifierKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::RotatedKeyDisallowed {
                key_role: ClaimVerifierKeyRole::DualClassical,
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::VoucherWindowOutsideKeyValidity {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                verifier_key_id: key_id,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::VerificationTimestampOutsideVoucherWindow {
                call_timestamp_unix_seconds: 1_700_009_000,
                issued_at_unix_seconds: 1_700_000_000,
                expires_at_unix_seconds: 1_700_001_000,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::VoucherNonceReplayed {
                deduplication_identity: dedup,
            },
            false,
        ),
        (
            ClaimVerifierSubstituteError::DeploymentIdentity(
                DeploymentIdentityError::ZeroDeploymentId,
            ),
            true,
        ),
        (
            ClaimVerifierSubstituteError::DeclarationEnvelope(
                ClaimVerifierDeclarationError::ZeroVerifierKeyId,
            ),
            true,
        ),
        (
            ClaimVerifierSubstituteError::VoucherProduct(IntentAndVoucherFormsError::ZeroChainId),
            true,
        ),
        (
            ClaimVerifierSubstituteError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            true,
        ),
        (
            ClaimVerifierSubstituteError::SingleUseWrapper(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            true,
        ),
    ];

    let contract_cases: Vec<(ClaimVerifierPortContractError, bool)> = vec![
        (
            ClaimVerifierPortContractError::EmptySection {
                section: ClaimVerifierPortContractSection::KeyQuery,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::MissingOuterEdgeRefusalCoverage {
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::RateLimited,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::MissingOuterEdgeRefusalCollaborator {
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::PlanMemberMismatch {
                section: ClaimVerifierPortContractSection::RoundTrip,
                case_index: 0,
                expected_member: ClaimVerifierIdentifier::Attestor,
                actual_member: ClaimVerifierIdentifier::Attestor,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::ConsumerContractFailure(
                ClaimVerifierConsumerContractError::EmptySection {
                    section: ClaimVerifierConsumerContractSection::Accepted,
                },
            ),
            true,
        ),
        (
            ClaimVerifierPortContractError::KeyQueryFailed {
                case_index: 0,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::KeyQueryOutputMismatch { case_index: 0 },
            false,
        ),
        (
            ClaimVerifierPortContractError::RoundTripRequestFailed {
                case_index: 0,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::RoundTripVerifyFailed {
                case_index: 0,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::RoundTripUnexpectedOutput { case_index: 0 },
            false,
        ),
        (
            ClaimVerifierPortContractError::RoundTripVoucherIdentityMismatch { case_index: 0 },
            false,
        ),
        (
            ClaimVerifierPortContractError::RoundTripReplayUnexpectedSuccess {
                case_index: 0,
                malleated: true,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::RoundTripReplayUnexpectedError {
                case_index: 0,
                malleated: false,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::RoundTripVoucherDecodeFailed {
                case_index: 0,
                reason: IntentAndVoucherFormsError::ZeroChainId,
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::RoundTripDeclarationFailed {
                case_index: 0,
                reason: ClaimVerifierDeclarationError::ZeroVerifierKeyId,
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::KeyLifecycleUnexpectedSuccess { case_index: 0 },
            false,
        ),
        (
            ClaimVerifierPortContractError::KeyLifecycleUnexpectedError {
                case_index: 0,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::OuterEdgeUnexpectedSuccess {
                case_index: 0,
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::TransportTimeout,
            },
            false,
        ),
        (
            ClaimVerifierPortContractError::OuterEdgeUnexpectedError {
                case_index: 0,
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable,
                error: build_claim_verifier_error(ClaimVerifierErrorOverrides::default()),
            },
            true,
        ),
        (
            ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierPortContractSection::OuterEdgeRefusal,
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            },
            false,
        ),
    ];

    // Act & Assert
    for (err, expect_source) in config_cases {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), expect_source);
    }
    for (err, expect_source) in sub_cases {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), expect_source);
    }
    for (err, expect_source) in contract_cases {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), expect_source);
    }
} // all_substitute_and_contract_errors_format_display_and_delegate_source
