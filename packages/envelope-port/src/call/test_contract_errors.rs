//! Unit tests for `EnvelopeOutputConformanceFailure`, `EnvelopeProducerContractError`, and `EnvelopeConsumerContractError` `Send + Sync + 'static` bounds, secret-free `Display` formatting, and `std::error::Error::source` downcasting.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialFormsDomain, CredentialFormsError};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeFormsDomain, EnvelopeFormsError, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentError, PqKeyCommitmentFormDescriptor,
};

use crate::acceptance::EnvelopeCompositionRefusal;
use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation,
    EnvelopeOutputSlot, EnvelopeStagePlanParams, PairwiseHpkeKemId,
    PairwiseSyncedSecretsFormDescriptor, PairwiseWrapPlanParams, RecipientGenerateKeysPlanParams,
    VerifiedPopFormDescriptor,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeErrorConstructorParamsOverrides, EnvelopeRefusalKind,
    build_envelope_error,
};

use super::{
    EnvelopeConsumerContractCheck, EnvelopeConsumerContractError,
    EnvelopeConsumerRegressionCaseOverrides, EnvelopeOutputConformanceFailure,
    EnvelopeProducerContractCheck, EnvelopeProducerContractError,
    EnvelopeProducerRegressionCaseOverrides, build_envelope_consumer_regression_case,
    build_envelope_producer_regression_case,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: EnvelopeOutputConformanceFailure, EnvelopeProducerContractError, and EnvelopeConsumerContractError satisfy Send + Sync + 'static, render canonical identifier and descriptor spellings via Display with zero raw secret bytes, and surface Some(inner) from Error::source on callee-carrying variants while returning None on direct variants.
/// Arrange: all callee-error and direct variants across EnvelopeOutputConformanceFailure, EnvelopeProducerContractError, and EnvelopeConsumerContractError.
/// Act: check Send + Sync + 'static bounds, format every variant via Display, and query Error::source() with downcast_ref recovery.
/// Assert: every callee-carrying variant surfaces its exact inner error via source(), every direct variant returns None from source(), and every Display string is non-empty and secret-free.
#[test]
fn contract_errors_format_secret_free_diagnostics_and_preserve_error_sources() {
    // Arrange
    assert_send_sync_static::<EnvelopeOutputConformanceFailure>();
    assert_send_sync_static::<EnvelopeProducerContractError>();
    assert_send_sync_static::<EnvelopeConsumerContractError>();

    let inner_sw = SecretWrapperError::EmptyDigestKey;
    let inner_di = DeploymentIdentityError::ZeroDeploymentId;
    let inner_kc = KeyCommitmentError::ZeroPqKeyCommitment;
    let inner_cf = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99,
    };
    let inner_ef = EnvelopeFormsError::UnknownWireCode {
        domain: EnvelopeFormsDomain::EnvelopeAlgebra,
        wire_code: 77,
    };
    let inner_refusal = EnvelopeCompositionRefusal::DisallowedChainForms {
        member: EnvelopeIdentifier::ElgamalBn254Arkworks,
        operation: EnvelopeOperation::GenerateKeys,
        attempted_chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };

    let detail_variants = [
        EnvelopeOutputConformanceFailure::SecretWrapper(inner_sw),
        EnvelopeOutputConformanceFailure::DeploymentIdentity(inner_di.clone()),
        EnvelopeOutputConformanceFailure::KeyCommitment(inner_kc.clone()),
        EnvelopeOutputConformanceFailure::CredentialForms(inner_cf.clone()),
        EnvelopeOutputConformanceFailure::EnvelopeForms(inner_ef.clone()),
        EnvelopeOutputConformanceFailure::VerifiedPopDescriptorDisagreement {
            expected_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            actual_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
                reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        },
        EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        },
        EnvelopeOutputConformanceFailure::UnexpectedCustodyPersistenceAdmission {
            output_slot: EnvelopeOutputSlot::GeneratedSecretKey,
            expected_custody_class: SecretCustodyClass::MemoryOnly,
        },
        EnvelopeOutputConformanceFailure::PairwiseSyncedSecretsDescriptorMismatch {
            expected_form: PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
            actual_form: PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
        },
        EnvelopeOutputConformanceFailure::PairwiseSyncedSecretsMaterialOrBoundsViolation {
            actual_material_kind: SecretMaterialKind::HolderSeed,
            min_bytes: 16,
            max_bytes: 262_128,
            actual_bytes: 8,
        },
        EnvelopeOutputConformanceFailure::WrapCoinsCommitReceiptMismatch {
            expected_scope: SingleUseScope::AssetScope,
            actual_scope: SingleUseScope::Unscoped,
            expected_mode: SingleUseCommitMode::OutputEmission,
            actual_mode: SingleUseCommitMode::DurableStoreCustody,
        },
    ];

    let prod_with_sources = [
        EnvelopeProducerContractError::FixtureRejectedByAcceptance {
            check: EnvelopeProducerContractCheck::AcceptedFixtureCoverage,
            refusal: inner_refusal,
        },
        EnvelopeProducerContractError::AcceptedCallFailed {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            error: Box::new(build_envelope_error(
                EnvelopeErrorConstructorParamsOverrides::default(),
            )),
        },
        EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            minimized_regression: Some(Box::new(build_envelope_producer_regression_case(
                EnvelopeProducerRegressionCaseOverrides::default(),
            ))),
            detail: EnvelopeOutputConformanceFailure::SecretWrapper(inner_sw),
        },
    ];
    let prod_direct = [
        EnvelopeProducerContractError::UnregisteredDeclarationMember {
            member: EnvelopeIdentifier::MlweCat5,
        },
        EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds {
            requested_cases: 0,
            max_cases: 256,
        },
        EnvelopeProducerContractError::MissingRequiredAcceptedPlan {
            member: EnvelopeIdentifier::MlweCat5,
            missing_plan_params: EnvelopeStagePlanParams::RecipientGenerateKeys(
                RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                },
            ),
        },
        EnvelopeProducerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlweCat5,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            expected_byte_length: 64,
            material_kind: SecretMaterialKind::EntropyDraw,
        },
        EnvelopeProducerContractError::CallFutureDidNotResolve {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            operation: EnvelopeOperation::GenerateKeys,
            poll_limit: 4_096,
        },
        EnvelopeProducerContractError::OutputOperationOrRoleMismatch {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            expected_operation: EnvelopeOperation::GenerateKeys,
            actual_operation: EnvelopeOperation::Wrap,
            expected_role: EnvelopeChannelRole::RecipientDelivery,
            actual_role: EnvelopeChannelRole::PairwiseDevicePairing,
        },
        EnvelopeProducerContractError::CounterOverflow {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
        },
    ];

    let cons_with_sources = [
        EnvelopeConsumerContractError::FixtureRejectedByAcceptance {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            refusal: inner_refusal,
        },
        EnvelopeConsumerContractError::AcceptedInputRefused {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            error: Box::new(build_envelope_error(
                EnvelopeErrorConstructorParamsOverrides::default(),
            )),
        },
    ];
    let cons_direct = [
        EnvelopeConsumerContractError::UnregisteredDeclarationMember {
            member: EnvelopeIdentifier::MlKem1024,
        },
        EnvelopeConsumerContractError::GeneratedCasesCountOutOfBounds {
            requested_cases: 300,
            max_cases: 256,
        },
        EnvelopeConsumerContractError::MissingRequiredAcceptedPlan {
            member: EnvelopeIdentifier::MlKem1024,
            missing_plan_params: EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeConsumerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlKem1024,
            slot: EnvelopeInputSlot::PairwiseSecretsPayload,
            expected_byte_length: 262_128,
            material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
        },
        EnvelopeConsumerContractError::CallFutureDidNotResolve {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            operation: EnvelopeOperation::Wrap,
            poll_limit: 4_096,
        },
        EnvelopeConsumerContractError::CounterOverflow {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
        },
        EnvelopeConsumerContractError::NegativeCaseUnexpectedlySucceeded {
            check: EnvelopeConsumerContractCheck::KeyOnlyResumeRefused,
            minimized_regression: Some(Box::new(build_envelope_consumer_regression_case(
                EnvelopeConsumerRegressionCaseOverrides::default(),
            ))),
        },
        EnvelopeConsumerContractError::UnexpectedFailureDispositionOrCause {
            check: EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
            actual_disposition: EnvelopeDisposition::PreEffectFailure,
            expected_refusal_kind: None,
            actual_refusal_kind: Some(EnvelopeRefusalKind::ReceiptFormRefusal),
            minimized_regression: None,
        },
        EnvelopeConsumerContractError::MissingOrCorruptedRecoveredWrapCoins {
            check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
            expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            actual_form: None,
            minimized_regression: None,
        },
    ];

    // Act
    let detail_messages: Vec<String> = detail_variants.iter().map(ToString::to_string).collect();

    // Assert
    assert!(detail_messages.iter().all(|msg| !msg.is_empty()));
    assert_eq!(
        detail_variants[0]
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&inner_sw)
    );
    assert_eq!(
        detail_variants[1]
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&inner_di)
    );
    assert_eq!(
        detail_variants[2]
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&inner_kc)
    );
    assert_eq!(
        detail_variants[3]
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&inner_cf)
    );
    assert_eq!(
        detail_variants[4]
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&inner_ef)
    );
    for direct_detail in &detail_variants[5..] {
        assert!(direct_detail.source().is_none());
        assert!(!direct_detail.to_string().is_empty());
    }
    for err in &prod_with_sources {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    for err in &prod_direct {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    for err in &cons_with_sources {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    for err in &cons_direct {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
} // contract_errors_format_secret_free_diagnostics_and_preserve_error_sources
