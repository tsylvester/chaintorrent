//! Unit tests for [`super::PublisherAuthorityIdentityError`] construction, metadata/inner-cause/single-use accessors, move extraction, and infallible [`identity_port::error::IdentityError`] conversion (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).

use std::error::Error as StdError;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use identity_port::acceptance::IdentityCompositionRefusal;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
};
use identity_port::error::{
    IdentityDisposition, IdentityNonRecoverableDisposition, IdentityRecoverableDisposition,
    IdentityRecoveryAction,
};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};

use crate::declaration::{
    PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER, PublisherAuthorityIdentityDeclarationError,
};

use super::{
    DidAnchorRejectionReason, PublisherAuthorityFailureCategory, PublisherAuthorityIdentityCause,
    PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorOutcome,
    PublisherAuthorityIdentityErrorParams, PublisherAuthorityIdentityErrorParamsOverrides,
    PublisherAuthorityInnerPortFamily, build_publisher_authority_identity_error,
};

fn make_secret_single_use(bytes: &[u8]) -> Result<SingleUseWrapper, Box<dyn StdError>> {
    let secret_form = SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: bytes.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: bytes.to_vec(),
    })?;
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })?;
    Ok(wrapper)
}

fn make_public_single_use(bytes: &[u8]) -> Result<SingleUseWrapper, Box<dyn StdError>> {
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })?;
    Ok(wrapper)
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-NEW-RECOVERABLE, BRANCH-IDENTITY-ERROR-METADATA-ACCESSORS, BRANCH-IDENTITY-ERROR-SINGLE-USE-FORM-INSPECTION
/// Contract: PublisherAuthorityIdentityError::new on Recoverable preserves metadata, custody class, and positional single-use form descriptors without cloning or consuming inputs.
/// Arrange: two distinct SingleUseWrapper inputs (secret-backed and public), a StageIdempotencyKey, and Recoverable ValueRefusal params.
/// Act: construct PublisherAuthorityIdentityError and invoke all metadata and single-use form inspectors.
/// Assert: member_identifier, operation, capability_layer, custody_class, disposition, recovery_action, category, stage_idempotency_key, inner_port_family, and positional single-use forms match exactly.
#[test]
fn new_recoverable_preserves_metadata_and_positional_single_use_forms()
-> Result<(), Box<dyn StdError>> {
    // Arrange
    let first = make_secret_single_use(b"FIRST_SECRET_INPUT_32_BYTES_0001")?;
    let second = make_public_single_use(b"PUB2")?;
    let first_form = first.form_descriptor();
    let second_form = second.form_descriptor();
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let error = PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::ConstructDidAnchor,
        capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
        recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
        stage_idempotency_key: Some(stage_key),
        cause: PublisherAuthorityIdentityCause::DidAnchor {
            reason: DidAnchorRejectionReason::JcsDigestConflict,
            did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            unconsumed_single_use_inputs: vec![first, second],
        },
    });

    // Assert
    assert_eq!(
        error.member_identifier(),
        PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER
    );
    assert_eq!(error.operation(), IdentityOperationKind::ConstructDidAnchor);
    assert_eq!(
        error.capability_layer(),
        IdentityCapabilityLayer::PostQuantumAnchor
    );
    assert_eq!(
        error.capability_layer_custody_class(),
        Some(SecretCustodyClass::CustodyProtected)
    );
    assert_eq!(error.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(
        error.recovery_action(),
        IdentityRecoveryAction::SupplyValidDidAnchorCommitments
    );
    assert_eq!(
        error.category(),
        PublisherAuthorityFailureCategory::DidAnchorConflict
    );
    assert_eq!(error.stage_idempotency_key(), Some(&stage_key));
    assert_eq!(error.inner_port_family(), None);
    assert!(error.has_unconsumed_single_use_inputs());
    assert_eq!(error.unconsumed_single_use_input_count(), 2);
    assert_eq!(
        error.unconsumed_single_use_forms(),
        vec![first_form, second_form]
    );
    Ok(())
}

/// Covers: IW-01, PC-01, XA-04, BRANCH-IDENTITY-ERROR-NEW-SETTLED-OR-AMBIGUOUS, BRANCH-IDENTITY-ERROR-METADATA-ACCESSORS, BRANCH-IDENTITY-ERROR-SINGLE-USE-FORM-INSPECTION
/// Contract: PublisherAuthorityIdentityError::new on SettledOrAmbiguous widens both non-recoverable dispositions and guarantees zero unconsumed single-use inputs.
/// Arrange: SettledPostEffect and AmbiguousInFlight params on PrincipalAccount (custody_class == None).
/// Act: construct both errors and query disposition, capability_layer_custody_class, and single-use inspectors.
/// Assert: dispositions widen to SettledPostEffectFailure and AmbiguousInFlightFailure, custody_class is None, and single-use inputs are empty.
#[test]
fn new_settled_or_ambiguous_has_zero_single_use_inputs_and_exact_dispositions() {
    // Arrange
    let settled_params = PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::BindPublisherAuthority,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::RetryWithFreshIdempotencyKey,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::CapabilityLayerReuse {
            first_layer: IdentityCapabilityLayer::ChainSigning,
            second_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
            disposition: IdentityNonRecoverableDisposition::SettledPostEffect,
        },
    };
    let ambiguous_params = PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::VerifyDidAnchor,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::DidAnchor {
            reason: DidAnchorRejectionReason::MixedVerificationMethods,
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
            disposition: IdentityNonRecoverableDisposition::AmbiguousInFlight,
        },
    };

    // Act
    let settled = PublisherAuthorityIdentityError::new(settled_params);
    let ambiguous = PublisherAuthorityIdentityError::new(ambiguous_params);

    // Assert
    assert_eq!(
        settled.disposition(),
        IdentityDisposition::SettledPostEffectFailure
    );
    assert_eq!(settled.capability_layer_custody_class(), None);
    assert!(!settled.has_unconsumed_single_use_inputs());
    assert_eq!(settled.unconsumed_single_use_input_count(), 0);
    assert!(settled.unconsumed_single_use_forms().is_empty());
    assert_eq!(
        ambiguous.disposition(),
        IdentityDisposition::AmbiguousInFlightFailure
    );
    assert!(!ambiguous.has_unconsumed_single_use_inputs());
    assert_eq!(ambiguous.unconsumed_single_use_input_count(), 0);
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-PRESERVED-INNER-ACCESSORS
/// Contract: Each of the seven typed preserved-cause reference accessors returns Some(&InnerError) solely on its matching cause variant and None on all other variants.
/// Arrange: seven PublisherAuthorityIdentityError instances carrying each preserved inner error plus one local DidAnchor error.
/// Act: invoke all seven typed accessors on every error instance.
/// Assert: each matching accessor returns Some(&expected) with whole-error equality, while every non-matching accessor returns None.
#[test]
fn preserved_inner_error_accessors_match_all_seven_inner_errors_losslessly() {
    // Arrange
    let decl_inner = PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
        expected: IdentityIdentifier::PublisherAuthority,
        actual: IdentityIdentifier::Escrow,
    };
    let comp_inner = IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq;
    let receipt_inner = IdentityDeclarationError::ZeroAssetRoot;
    let hash_expected = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let sig_expected = build_signature_error(SignatureErrorConstructorParamsOverrides::default());
    let cf_expected = build_chain_forms_error(ChainFormsErrorParamsOverrides::default());
    let chain_expected = build_chain_error(ChainErrorOverrides::default());

    let decl_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Declaration(
                decl_inner.clone(),
            )),
            ..Default::default()
        });
    let comp_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Composition(comp_inner)),
            ..Default::default()
        });
    let receipt_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Receipt(
                receipt_inner.clone(),
            )),
            ..Default::default()
        });
    let hash_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Hashing {
                operation: HashingOperationKind::CommitMerkle,
                source: Box::new(build_hashing_error(
                    HashingErrorConstructorParamsOverrides::default(),
                )),
            }),
            ..Default::default()
        });
    let sig_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Signature {
                operation: SignatureOperationKind::Verify,
                source: Box::new(build_signature_error(
                    SignatureErrorConstructorParamsOverrides::default(),
                )),
            }),
            ..Default::default()
        });
    let cf_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::ChainForms {
                operation: ChainFormsOperationKind::DerivePrincipal,
                source: Box::new(build_chain_forms_error(
                    ChainFormsErrorParamsOverrides::default(),
                )),
            }),
            ..Default::default()
        });
    let chain_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Ledger {
                operation: ChainOperation::ReadAccountAndEnvelopeKeys,
                source: Box::new(build_chain_error(ChainErrorOverrides::default())),
            }),
            ..Default::default()
        });
    let local_err = build_publisher_authority_identity_error(
        PublisherAuthorityIdentityErrorParamsOverrides::default(),
    );

    // Act
    let decl_got = decl_err.declaration_error();
    let comp_got = comp_err.composition_refusal();
    let receipt_got = receipt_err.receipt_error();
    let hash_got = hash_err.hashing_error();
    let sig_got = sig_err.signature_error();
    let cf_got = cf_err.chain_forms_error();
    let chain_got = chain_err.chain_error();

    // Assert
    assert_eq!(decl_got, Some(&decl_inner));
    assert!(decl_err.composition_refusal().is_none());
    assert!(decl_err.hashing_error().is_none());

    assert_eq!(comp_got, Some(&comp_inner));
    assert!(comp_err.declaration_error().is_none());
    assert!(comp_err.receipt_error().is_none());

    assert_eq!(receipt_got, Some(&receipt_inner));
    assert!(receipt_err.signature_error().is_none());

    assert_eq!(hash_got, Some(&hash_expected));
    assert_eq!(
        hash_err.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::Hashing)
    );
    assert!(hash_err.signature_error().is_none());

    assert_eq!(sig_got, Some(&sig_expected));
    assert_eq!(
        sig_err.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::Signature)
    );
    assert!(sig_err.chain_forms_error().is_none());

    assert_eq!(cf_got, Some(&cf_expected));
    assert_eq!(
        cf_err.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::TranscriptForms)
    );
    assert!(cf_err.chain_error().is_none());

    assert_eq!(chain_got, Some(&chain_expected));
    assert_eq!(
        chain_err.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::ChainLedger)
    );
    assert!(chain_err.declaration_error().is_none());

    assert!(local_err.declaration_error().is_none());
    assert!(local_err.composition_refusal().is_none());
    assert!(local_err.receipt_error().is_none());
    assert!(local_err.hashing_error().is_none());
    assert!(local_err.signature_error().is_none());
    assert!(local_err.chain_forms_error().is_none());
    assert!(local_err.chain_error().is_none());
}

/// Covers: XA-04, BRANCH-IDENTITY-ERROR-SINGLE-USE-EXTRACTION
/// Contract: into_unconsumed_single_use_inputs and into_recovery_split extract move-only SingleUseWrapper inputs intact without cloning while preserving all error metadata on error_without_inputs.
/// Arrange: two identical Recoverable errors each holding one secret-backed SingleUseWrapper.
/// Act: consume the first with into_unconsumed_single_use_inputs and the second with into_recovery_split.
/// Assert: both return the exact SingleUseWrapper value, and error_without_inputs preserves all metadata with zero remaining inputs.
#[test]
fn single_use_extraction_and_recovery_split_preserve_custody() -> Result<(), Box<dyn StdError>> {
    // Arrange
    let secret_bytes = b"MOVE_ONLY_RECOVERY_PAYLOAD_32B!!";
    let expected_wrapper = make_secret_single_use(secret_bytes)?;
    let err_direct =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                unconsumed_single_use_inputs: vec![make_secret_single_use(secret_bytes)?],
            }),
            ..Default::default()
        });
    let err_split =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                unconsumed_single_use_inputs: vec![make_secret_single_use(secret_bytes)?],
            }),
            ..Default::default()
        });
    let expected_without_inputs =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                unconsumed_single_use_inputs: Vec::new(),
            }),
            ..Default::default()
        });

    // Act
    let extracted_direct = err_direct.into_unconsumed_single_use_inputs();
    let split = err_split.into_recovery_split();

    // Assert
    assert_eq!(
        extracted_direct,
        vec![make_secret_single_use(secret_bytes)?]
    );
    assert_eq!(split.unconsumed_single_use_inputs, vec![expected_wrapper]);
    assert_eq!(split.error_without_inputs, expected_without_inputs);
    assert!(
        !split
            .error_without_inputs
            .has_unconsumed_single_use_inputs()
    );
    Ok(())
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-INTO-IDENTITY-ERROR-RECOVERABLE, BRANCH-IDENTITY-ERROR-INTO-IDENTITY-ERROR-SETTLED-OR-AMBIGUOUS
/// Contract: into_identity_error converts both Recoverable and SettledOrAmbiguous errors infallibly into IdentityError with downcastable &PublisherAuthorityIdentityError matching the inner error without inputs, plus move-recovered SingleUseWrapper inputs on Recoverable.
/// Arrange: one Recoverable error carrying a SingleUseWrapper and one SettledOrAmbiguous error.
/// Act: convert both via into_identity_error(), downcast via downcast_member_source_ref and Error::source(), and extract single-use inputs.
/// Assert: outer IdentityError metadata matches, downcasted &PublisherAuthorityIdentityError equals expected_without_inputs, and single-use inputs are recovered solely on Recoverable.
#[test]
fn into_identity_error_preserves_member_source_and_single_use_custody()
-> Result<(), Box<dyn StdError>> {
    // Arrange
    let secret_bytes = b"IDENTITY_ERROR_MOVE_RECOVERY_32B";
    let expected_wrapper = make_secret_single_use(secret_bytes)?;
    let recoverable_member =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::RecipientEnvelopeKey),
            recovery_action: Some(IdentityRecoveryAction::SeparateCapabilityLayerKeys),
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: vec![make_secret_single_use(secret_bytes)?],
            }),
            ..Default::default()
        });
    let expected_recoverable_source =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::RecipientEnvelopeKey),
            recovery_action: Some(IdentityRecoveryAction::SeparateCapabilityLayerKeys),
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            }),
            ..Default::default()
        });
    let settled_member =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
            capability_layer: Some(IdentityCapabilityLayer::PostQuantumAnchor),
            recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
                disposition: IdentityNonRecoverableDisposition::AmbiguousInFlight,
            }),
            ..Default::default()
        });
    let expected_settled_source =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
            capability_layer: Some(IdentityCapabilityLayer::PostQuantumAnchor),
            recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
                disposition: IdentityNonRecoverableDisposition::AmbiguousInFlight,
            }),
            ..Default::default()
        });

    // Act
    let recoverable_id_err = recoverable_member.into_identity_error();
    let settled_id_err = settled_member.into_identity_error();
    let recoverable_downcast_matches = recoverable_id_err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        == Some(&expected_recoverable_source);
    let recoverable_source_matches = recoverable_id_err
        .source()
        .and_then(|src| src.downcast_ref::<PublisherAuthorityIdentityError>())
        == Some(&expected_recoverable_source);
    let settled_downcast_matches = settled_id_err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        == Some(&expected_settled_source);
    let settled_source_matches = settled_id_err
        .source()
        .and_then(|src| src.downcast_ref::<PublisherAuthorityIdentityError>())
        == Some(&expected_settled_source);
    let recoverable_disp = recoverable_id_err.disposition();
    let settled_disp = settled_id_err.disposition();
    let recovered_inputs = recoverable_id_err.into_unconsumed_single_use_inputs();
    let settled_inputs = settled_id_err.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(recoverable_disp, IdentityDisposition::ValueRefusal);
    assert!(recoverable_downcast_matches);
    assert!(recoverable_source_matches);
    assert_eq!(recovered_inputs, vec![expected_wrapper]);
    assert_eq!(settled_disp, IdentityDisposition::AmbiguousInFlightFailure);
    assert!(settled_downcast_matches);
    assert!(settled_source_matches);
    assert!(settled_inputs.is_empty());
    Ok(())
}
