//! Unit tests for secret-free `Debug`/`Display`, lossless `std::error::Error::source` chaining, and `PartialEq`/`Eq` across [`super`] (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).

use std::error::Error as StdError;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::{
    ChainFormsError, ChainFormsErrorParamsOverrides, build_chain_forms_error,
};
use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainError, ChainErrorOverrides, build_chain_error};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use identity_port::acceptance::IdentityCompositionRefusal;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
};
use identity_port::error::{
    IdentityNonRecoverableDisposition, IdentityRecoverableDisposition, IdentityRecoveryAction,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::{
    SignatureError, SignatureErrorConstructorParamsOverrides, build_signature_error,
};

use crate::declaration::PublisherAuthorityIdentityDeclarationError;

use super::{
    AuthorityBindingRejectionReason, DidAnchorRejectionReason, PublisherAuthorityIdentityCause,
    PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorOutcome,
    PublisherAuthorityIdentityErrorParams, PublisherAuthorityIdentityErrorParamsOverrides,
    PublisherAuthorityIdentityErrorRecoverySplit, build_publisher_authority_identity_error,
};

const SECRET_SENTINEL: &[u8] = b"DO_NOT_LEAK_SECRET_SENTINEL_32B!";
const SECRET_SENTINEL_ALT: &[u8] = b"DIFFERENT_SECRET_SENTINEL_32B_!!";

fn make_secret_wrapper(bytes: &[u8]) -> Result<SingleUseWrapper, Box<dyn StdError>> {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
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

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on PublisherAuthorityIdentityError, Outcome, Params, RecoverySplit, and Cause render only canonical names, guidance, form descriptors, and inner messages while never leaking raw secret bytes or suggesting insecure bypasses.
/// Arrange: secret-backed SingleUseWrapper carrying SECRET_SENTINEL inside Params, Outcome, RecoverySplit, and PublisherAuthorityIdentityError across local and inner causes.
/// Act: format each value via Debug and Display.
/// Assert: none of the formatted strings contain SECRET_SENTINEL or bypass keywords, while Display includes canonical operation, disposition, category, and guidance text.
#[test]
fn debug_and_display_are_secret_free_and_bypass_free() -> Result<(), Box<dyn StdError>> {
    // Arrange
    let sentinel_str = std::str::from_utf8(SECRET_SENTINEL)?;
    let params = PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::BindPublisherAuthority,
        capability_layer: IdentityCapabilityLayer::ChainSigning,
        recovery_action: IdentityRecoveryAction::ProveExplicitPublisherAuthority,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::AuthorityBinding {
            reason: AuthorityBindingRejectionReason::RecipientPopRejected,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
            pop_statement_form: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            unconsumed_single_use_inputs: vec![make_secret_wrapper(SECRET_SENTINEL)?],
        },
    };
    let params_debug = format!("{params:?}");
    let outcome_debug = format!("{:?}", params.outcome);
    let error = PublisherAuthorityIdentityError::new(params);
    let error_display = error.to_string();
    let error_debug = format!("{error:?}");
    let split = error.into_recovery_split();
    let split_debug = format!("{split:?}");

    // Act
    let all_outputs = [
        params_debug.as_str(),
        outcome_debug.as_str(),
        error_display.as_str(),
        error_debug.as_str(),
        split_debug.as_str(),
    ];

    // Assert
    for text in all_outputs {
        assert!(!text.contains(sentinel_str));
        assert!(!text.to_ascii_lowercase().contains("bypass"));
        assert!(!text.to_ascii_lowercase().contains("disable verification"));
    }
    assert!(error_display.contains("bind_publisher_authority"));
    assert!(error_display.contains("value_refusal"));
    assert!(error_display.contains("authority_verification"));
    assert!(error_display.contains("recipient_pop_rejected"));
    assert!(
        error_display.contains(IdentityRecoveryAction::ProveExplicitPublisherAuthority.guidance())
    );
    Ok(())
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-SOURCE-CHAIN
/// Contract: std::error::Error::source returns Some(inner) downcasting to the exact preserved error on all seven inner-error cause variants and returns None on all three local cause variants.
/// Arrange: ten PublisherAuthorityIdentityError values spanning all seven preserved inner-error variants and all three local variants.
/// Act: invoke std::error::Error::source() on each error and downcast to the expected concrete inner error type.
/// Assert: all seven inner-error variants downcast with whole-error equality, and all three local variants yield None.
#[test]
fn error_source_chain_downcasts_all_seven_inner_errors_and_is_none_for_local_causes() {
    // Arrange
    let expected_decl = PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
        expected: IdentityIdentifier::PublisherAuthority,
        actual: IdentityIdentifier::Escrow,
    };
    let expected_comp = IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq;
    let expected_receipt = IdentityDeclarationError::ZeroAssetRoot;
    let expected_hash = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let expected_sig = build_signature_error(SignatureErrorConstructorParamsOverrides::default());
    let expected_cf = build_chain_forms_error(ChainFormsErrorParamsOverrides::default());
    let expected_chain = build_chain_error(ChainErrorOverrides::default());

    let decl_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Declaration(
                expected_decl.clone(),
            )),
            ..Default::default()
        });
    let comp_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Composition(expected_comp)),
            ..Default::default()
        });
    let receipt_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::Receipt(
                expected_receipt.clone(),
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
    let did_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::EnvelopeKeyDiscrepancy,
                did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            }),
            ..Default::default()
        });
    let reuse_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::HandshakeSigning,
                second_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
            }),
            ..Default::default()
        });
    let binding_err =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            cause: Some(PublisherAuthorityIdentityCause::AuthorityBinding {
                reason: AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                envelope_public_key_form: None,
                pop_statement_form: None,
            }),
            ..Default::default()
        });

    // Act
    let decl_src = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<PublisherAuthorityIdentityDeclarationError>());
    let comp_src = comp_err
        .source()
        .and_then(|s| s.downcast_ref::<IdentityCompositionRefusal>());
    let receipt_src = receipt_err
        .source()
        .and_then(|s| s.downcast_ref::<IdentityDeclarationError>());
    let hash_src = hash_err
        .source()
        .and_then(|s| s.downcast_ref::<HashingError>());
    let sig_src = sig_err
        .source()
        .and_then(|s| s.downcast_ref::<SignatureError>());
    let cf_src = cf_err
        .source()
        .and_then(|s| s.downcast_ref::<ChainFormsError>());
    let chain_src = chain_err
        .source()
        .and_then(|s| s.downcast_ref::<ChainError>());

    // Assert
    assert_eq!(decl_src, Some(&expected_decl));
    assert_eq!(comp_src, Some(&expected_comp));
    assert_eq!(receipt_src, Some(&expected_receipt));
    assert_eq!(hash_src, Some(&expected_hash));
    assert_eq!(sig_src, Some(&expected_sig));
    assert_eq!(cf_src, Some(&expected_cf));
    assert_eq!(chain_src, Some(&expected_chain));
    assert!(did_err.source().is_none());
    assert!(reuse_err.source().is_none());
    assert!(binding_err.source().is_none());
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-EQUALITY
/// Contract: PartialEq/Eq on PublisherAuthorityIdentityError, Cause, Outcome, Params, and RecoverySplit compare every structural field and constant-time SingleUseWrapper content under test-support.
/// Arrange: matching pairs and field-differing pairs across error, cause, outcome, params, and recovery split (including differing secret bytes in SingleUseWrapper).
/// Act: evaluate == and != across matching and mismatching pairs.
/// Assert: identical structures compare equal while any difference in metadata, cause, disposition, or single-use wrapper bytes compares unequal.
#[test]
fn structural_equality_compares_all_fields_and_single_use_wrappers() -> Result<(), Box<dyn StdError>>
{
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let make_params = |bytes: &[u8],
                       op: IdentityOperationKind|
     -> Result<PublisherAuthorityIdentityErrorParams, Box<dyn StdError>> {
        Ok(PublisherAuthorityIdentityErrorParams {
            operation: op,
            capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            stage_idempotency_key: Some(stage_key),
            cause: PublisherAuthorityIdentityCause::ChainForms {
                operation: ChainFormsOperationKind::DerivePrincipal,
                source: Box::new(build_chain_forms_error(
                    ChainFormsErrorParamsOverrides::default(),
                )),
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: vec![make_secret_wrapper(bytes)?],
            },
        })
    };

    let params_a = make_params(SECRET_SENTINEL, IdentityOperationKind::VerifyDidAnchor)?;
    let params_b = make_params(SECRET_SENTINEL, IdentityOperationKind::VerifyDidAnchor)?;
    let params_diff_secret =
        make_params(SECRET_SENTINEL_ALT, IdentityOperationKind::VerifyDidAnchor)?;
    let params_diff_op = make_params(SECRET_SENTINEL, IdentityOperationKind::ConstructDidAnchor)?;

    let outcome_settled_a = PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
        disposition: IdentityNonRecoverableDisposition::SettledPostEffect,
    };
    let outcome_settled_b = PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous {
        disposition: IdentityNonRecoverableDisposition::AmbiguousInFlight,
    };

    let err_a = PublisherAuthorityIdentityError::new(make_params(
        SECRET_SENTINEL,
        IdentityOperationKind::VerifyDidAnchor,
    )?);
    let err_b = PublisherAuthorityIdentityError::new(make_params(
        SECRET_SENTINEL,
        IdentityOperationKind::VerifyDidAnchor,
    )?);
    let err_diff_secret = PublisherAuthorityIdentityError::new(make_params(
        SECRET_SENTINEL_ALT,
        IdentityOperationKind::VerifyDidAnchor,
    )?);

    let split_a = PublisherAuthorityIdentityErrorRecoverySplit {
        error_without_inputs: build_publisher_authority_identity_error(
            PublisherAuthorityIdentityErrorParamsOverrides::default(),
        ),
        unconsumed_single_use_inputs: vec![make_secret_wrapper(SECRET_SENTINEL)?],
    };
    let split_b = PublisherAuthorityIdentityErrorRecoverySplit {
        error_without_inputs: build_publisher_authority_identity_error(
            PublisherAuthorityIdentityErrorParamsOverrides::default(),
        ),
        unconsumed_single_use_inputs: vec![make_secret_wrapper(SECRET_SENTINEL)?],
    };
    let split_diff = PublisherAuthorityIdentityErrorRecoverySplit {
        error_without_inputs: build_publisher_authority_identity_error(
            PublisherAuthorityIdentityErrorParamsOverrides::default(),
        ),
        unconsumed_single_use_inputs: vec![make_secret_wrapper(SECRET_SENTINEL_ALT)?],
    };

    // Act
    let params_eq = params_a == params_b;
    let params_ne_secret = params_a != params_diff_secret;
    let params_ne_op = params_a != params_diff_op;
    let outcome_ne = outcome_settled_a != outcome_settled_b;
    let err_eq = err_a == err_b;
    let err_ne_secret = err_a != err_diff_secret;
    let split_eq = split_a == split_b;
    let split_ne = split_a != split_diff;

    // Assert
    assert!(params_eq);
    assert!(params_ne_secret);
    assert!(params_ne_op);
    assert!(outcome_ne);
    assert!(err_eq);
    assert!(err_ne_secret);
    assert!(split_eq);
    assert!(split_ne);
    Ok(())
}
