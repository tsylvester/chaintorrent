//! Unit tests for [`super::IngestPortValidationError`] infallible [`crate::error::IngestError`] conversions, secret-free `Display`/`Error::source`, and [`super::IIngestPort`] dynamic dispatchability and thread safety.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestDeclarationError, IngestInputSlot, IngestOutputSlot,
};
use crate::error::{
    IngestBoundarySlot, IngestDisposition, IngestFailedCapability, IngestRecoveryAction,
    RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParamsOverrides,
    build_recoverable_refusal_ingest_error,
};

use super::interface::{
    IIngestPort, IngestCallFuture, IngestPortParams, IngestPortPayload, IngestPortValidationError,
};
use super::mock::{
    PortValidationIntoIngestErrorParamsOverrides, build_port_validation_into_ingest_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}
fn assert_copy_send_sync_static<T: Copy + Send + Sync + 'static>() {}
fn assert_future_is_send<'a, F: std::future::Future + Send + 'a>() {}

fn assert_borrowed_dyn_dispatch(
    borrowed: &dyn IIngestPort,
    params: IngestPortParams,
    payload: IngestPortPayload,
) -> IngestCallFuture<'_> {
    borrowed.invoke(params, payload)
}

fn assert_boxed_as_dyn(boxed: Box<dyn IIngestPort>) -> Box<dyn IIngestPort> {
    let _as_ref: &dyn IIngestPort = boxed.as_ref();
    boxed
}

fn assert_shared_dyn_dispatch(
    shared: &Arc<dyn IIngestPort>,
    params: IngestPortParams,
    payload: IngestPortPayload,
) -> IngestCallFuture<'_> {
    shared.invoke(params, payload)
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VALIDATION-ERROR-INTO-INGEST-ERROR
/// Contract: every IngestPortValidationError variant converts infallibly into its exact RecoverableIngestRefusalDetail and IngestError via IngestError::from_recoverable_refusal, preserving canonical disposition, failed capability, safe recovery action, Error::source, and moved SingleUseWrapper custody.
/// Arrange: all five IngestPortValidationError variants paired with empty and secret-backed non-empty PortValidationIntoIngestErrorParams maps and expected IngestError fixtures.
/// Act: invoke into_recoverable_refusal_detail and into_ingest_error across empty and single-use-carrying parameter sets for each variant.
/// Assert: every detail and whole empty and single-use-carrying IngestError matches the expected IngestError, NonCtMerkle512CommitmentScheme preserves IngestDeclarationError via Error::source, and into_unconsumed_single_use_inputs extracts the moved SingleUseWrapper intact under test-only constant-time equality.
#[test]
fn validation_error_converts_infallibly_to_recoverable_detail_and_ingest_error() {
    // Arrange
    let cases = [
        (
            IngestPortValidationError::DisallowedIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            RecoverableIngestRefusalDetail::DisallowedIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            IngestDisposition::PreEffectFailure,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
            false,
        ),
        (
            IngestPortValidationError::DisallowedTlsProfile {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            RecoverableIngestRefusalDetail::DisallowedTlsProfile {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            IngestDisposition::ValueRefusal,
            IngestFailedCapability::UpstreamTransport,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
            false,
        ),
        (
            IngestPortValidationError::NonCtMerkle512CommitmentScheme {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme: CommitmentSchemeId::Blake3Bao1k,
                },
            },
            IngestDisposition::ValueRefusal,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
            true,
        ),
        (
            IngestPortValidationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::EcdsaP384,
            },
            RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::EcdsaP384,
            },
            IngestDisposition::ValueRefusal,
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
            false,
        ),
        (
            IngestPortValidationError::ReceiptFormMismatch {
                slot: IngestBoundarySlot::Output(IngestOutputSlot::VerifiedUpstreamTarball),
            },
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Output(IngestOutputSlot::VerifiedUpstreamTarball),
            },
            IngestDisposition::ValueRefusal,
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
            false,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(
                validation_error,
                expected_detail,
                expected_disposition,
                expected_capability,
                expected_recovery,
                expects_declaration_source,
            )| {
                let actual_detail = validation_error.into_recoverable_refusal_detail();
                let empty_params = build_port_validation_into_ingest_error_params(
                    PortValidationIntoIngestErrorParamsOverrides::default(),
                );
                let expected_empty_error = build_recoverable_refusal_ingest_error(
                    RecoverableRefusalIngestErrorParamsOverrides {
                        detail: Some(expected_detail.clone()),
                        ..Default::default()
                    },
                );
                let actual_empty_error = validation_error.into_ingest_error(empty_params);

                let mut input_map: BTreeMap<IngestInputSlot, SingleUseWrapper> = BTreeMap::new();
                input_map.insert(
                    IngestInputSlot::TarballFetchRequest,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
                );
                let mut expected_custody_map: BTreeMap<IngestInputSlot, SingleUseWrapper> =
                    BTreeMap::new();
                expected_custody_map.insert(
                    IngestInputSlot::TarballFetchRequest,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
                );
                let mut expected_recovered_map: BTreeMap<IngestInputSlot, SingleUseWrapper> =
                    BTreeMap::new();
                expected_recovered_map.insert(
                    IngestInputSlot::TarballFetchRequest,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
                );

                let non_empty_params = build_port_validation_into_ingest_error_params(
                    PortValidationIntoIngestErrorParamsOverrides {
                        unconsumed_single_use_inputs: Some(input_map),
                        ..Default::default()
                    },
                );
                let expected_with_custody = build_recoverable_refusal_ingest_error(
                    RecoverableRefusalIngestErrorParamsOverrides {
                        detail: Some(expected_detail.clone()),
                        unconsumed_single_use_inputs: Some(expected_custody_map),
                        ..Default::default()
                    },
                );
                let actual_with_custody = validation_error.into_ingest_error(non_empty_params);

                (
                    actual_detail,
                    expected_detail,
                    actual_empty_error,
                    expected_empty_error,
                    expected_disposition,
                    expected_capability,
                    expected_recovery,
                    expects_declaration_source,
                    actual_with_custody,
                    expected_with_custody,
                    expected_recovered_map,
                )
            },
        )
        .collect();

    // Assert
    for (
        actual_detail,
        expected_detail,
        actual_empty_error,
        expected_empty_error,
        expected_disposition,
        expected_capability,
        expected_recovery,
        expects_declaration_source,
        actual_with_custody,
        expected_with_custody,
        expected_recovered_map,
    ) in results
    {
        assert_eq!(actual_detail, expected_detail);
        assert_eq!(actual_empty_error, expected_empty_error);
        assert_eq!(actual_empty_error.disposition(), expected_disposition);
        assert_eq!(actual_empty_error.failed_capability(), expected_capability);
        assert_eq!(actual_empty_error.recovery_action(), expected_recovery);
        assert!(!actual_empty_error.has_unconsumed_single_use_inputs());
        if expects_declaration_source {
            let source_decl = actual_empty_error
                .source()
                .and_then(|source| source.downcast_ref::<IngestDeclarationError>());
            assert_eq!(
                source_decl,
                Some(
                    &IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                        actual_scheme: CommitmentSchemeId::Blake3Bao1k,
                    }
                )
            );
        } else {
            assert!(actual_empty_error.source().is_none());
        }
        assert_eq!(actual_with_custody, expected_with_custody);
        assert!(actual_with_custody.has_unconsumed_single_use_inputs());
        assert_eq!(actual_with_custody.unconsumed_single_use_slot_count(), 1);
        assert_eq!(
            actual_with_custody.into_unconsumed_single_use_inputs(),
            expected_recovered_map
        );
    }
} // validation_error_converts_infallibly_to_recoverable_detail_and_ingest_error

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: IngestPortValidationError formats canonical identifier spellings without secrets or bypass guidance, reports None from std::error::Error::source, and satisfies Copy + Send + Sync + 'static.
/// Arrange: all five IngestPortValidationError variants paired with their expected canonical identifier spellings.
/// Act: format each variant via Display, inspect Error::source, and verify Copy + Send + Sync + 'static trait bounds.
/// Assert: IngestPortValidationError satisfies Copy + Send + Sync + 'static, each rendered Display string includes every expected canonical spelling and excludes all TLS/digest/attestation bypass tokens, and Error::source returns None.
#[test]
fn validation_error_display_is_canonical_secret_free_and_source_is_none() {
    // Arrange
    assert_copy_send_sync_static::<IngestPortValidationError>();
    let forbidden_tokens = [
        "--insecure",
        "skip-tls",
        "skip-verify",
        "disable-tls",
        "bypass",
    ];
    let cases: [(IngestPortValidationError, &[&str]); 5] = [
        (
            IngestPortValidationError::DisallowedIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
            },
            &[IdempotencyScopeKind::SagaFinalizer.name()],
        ),
        (
            IngestPortValidationError::DisallowedTlsProfile {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            &[TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel.name()],
        ),
        (
            IngestPortValidationError::NonCtMerkle512CommitmentScheme {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            &[CommitmentSchemeId::Blake3Bao1k.name()],
        ),
        (
            IngestPortValidationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::MlDsa87,
            },
            &[
                IngestAttestationSchemePolicy::EcdsaP256Only.name(),
                SignatureSchemeId::MlDsa87.name(),
            ],
        ),
        (
            IngestPortValidationError::ReceiptFormMismatch {
                slot: IngestBoundarySlot::Input(IngestInputSlot::EscrowProvenanceBindingInput),
            },
            &[IngestBoundarySlot::Input(IngestInputSlot::EscrowProvenanceBindingInput).name()],
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(error, expected_spellings)| {
            let rendered = format!("{error}");
            let has_source = error.source().is_some();
            (rendered, has_source, expected_spellings)
        })
        .collect();

    // Assert
    for (rendered, has_source, expected_spellings) in results {
        let lowercase = rendered.to_ascii_lowercase();
        for spelling in expected_spellings {
            assert!(
                rendered.contains(spelling),
                "expected '{spelling}' in rendered message '{rendered}'"
            );
        }
        for forbidden in forbidden_tokens {
            assert!(
                !lowercase.contains(forbidden),
                "unexpected bypass token '{forbidden}' in '{rendered}'"
            );
        }
        assert!(!has_source);
    }
} // validation_error_display_is_canonical_secret_free_and_source_is_none

/// Covers: FF-01, PC-02, LC08, S30
/// Contract: IIngestPort is dyn-compatible across &dyn IIngestPort, Box<dyn IIngestPort>, and Arc<dyn IIngestPort> with Send + Sync trait bounds and Send IngestCallFuture return.
/// Arrange: compile-time trait-bound assertions for Box<dyn IIngestPort>, Arc<dyn IIngestPort>, and IngestCallFuture<'static>.
/// Act: instantiate the compile-time bound checks and reference the dyn IIngestPort dispatch function pointer.
/// Assert: trait-object dispatch and Send + Sync + 'static bounds hold without concrete or adapter types.
#[test]
fn ingest_port_trait_is_dyn_compatible_and_send_sync() {
    // Arrange
    assert_send_sync_static::<Box<dyn IIngestPort>>();
    assert_send_sync_static::<Arc<dyn IIngestPort>>();
    assert_future_is_send::<IngestCallFuture<'static>>();

    // Act
    let borrowed_fn: for<'a> fn(
        &'a dyn IIngestPort,
        IngestPortParams,
        IngestPortPayload,
    ) -> IngestCallFuture<'a> = assert_borrowed_dyn_dispatch;
    let boxed_fn: fn(Box<dyn IIngestPort>) -> Box<dyn IIngestPort> = assert_boxed_as_dyn;
    let shared_fn: for<'a> fn(
        &'a Arc<dyn IIngestPort>,
        IngestPortParams,
        IngestPortPayload,
    ) -> IngestCallFuture<'a> = assert_shared_dyn_dispatch;

    // Assert
    assert!(std::mem::size_of_val(&borrowed_fn) > 0);
    assert!(std::mem::size_of_val(&boxed_fn) > 0);
    assert!(std::mem::size_of_val(&shared_fn) > 0);
} // ingest_port_trait_is_dyn_compatible_and_send_sync
