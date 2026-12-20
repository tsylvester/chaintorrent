//! Unit tests proving `CustodyMemberDeclaration`, secret-free `CustodyDeclarationError` formatting, and the four-slot conformance runner in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyDeclarationConformanceCheck,
    CustodyDeclarationConformanceError, CustodyDeclarationConformanceFn,
    CustodyDeclarationConformanceSuccessReturn, CustodyDeclarationDomain, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyRecordKind, CustodyRecoveryMode, CustodyRoleTopologySpec, DeviceAdmissionCapability,
    DeviceRole, MultiDeviceCustodyMode, RecipientEnvelopeAlgebra, SharedCompensableOperation,
    SharedResumableOperation,
};
use super::mock_conformance::run_custody_declaration_conformance;
use super::mock_plan_and_conformance::{
    CustodyBlobHeaderRegressionCaseOverrides, CustodyDeclarationConformanceDepsOverrides,
    CustodyDeclarationConformanceParamsOverrides, CustodyDeclarationConformancePayloadOverrides,
    CustodyMemberDeclarationConstructorParamsOverrides,
    CustodyMemberDeclarationInfallibleParamsOverrides, build_custody_blob_header_regression_case,
    build_custody_declaration_conformance_deps, build_custody_declaration_conformance_params,
    build_custody_declaration_conformance_payload,
    build_custody_member_declaration_constructor_params,
    build_custody_member_declaration_infallible_params, mock_run_custody_declaration_conformance,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-MEMBER-DECLARATION-NEW-INFALLIBLE, BRANCH-MEMBER-DECLARATION-TRY-NEW-EMPTY-CAPABILITY-OR-VERSION-SET, BRANCH-MEMBER-DECLARATION-TRY-NEW-MULTI-DEVICE-OR-ADMISSION-MISMATCH, BRANCH-MEMBER-DECLARATION-TRY-NEW-ROLE-CONFINED-CAPABILITY-MISMATCH, BRANCH-MEMBER-DECLARATION-TRY-NEW-UNCOVERED-SUITE-OR-ROTATION-ANCHOR, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID, BRANCH-MEMBER-DECLARATION-NO-FIXED-INNER-SELECTIONS
/// Contract: CustodyMemberDeclaration::new builds valid declarations across all three topologies, try_new enforces non-empty capability sets, multi-device/admission consistency, role confinement, upgrade-suite coverage, and rotation-guarded anchor support, and has_fixed_inner_family_selections returns false.
/// Arrange: infallible params across RootSingleDevice, RootAndPairedReaders, and ReaderOnly topologies plus invalid boundary constructor params for each refusal class.
/// Act: invoke CustodyMemberDeclaration::new, try_new, and has_fixed_inner_family_selections.
/// Assert: infallible and valid declarations succeed with has_fixed_inner_family_selections() == false while each invalid boundary input returns its exact CustodyDeclarationError.
#[test]
fn custody_member_declaration_enforces_capabilities_topology_and_role_confinement() {
    // Arrange
    let root_single =
        CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
            CustodyMemberDeclarationInfallibleParamsOverrides {
                role_topology: Some(CustodyRoleTopologySpec::RootSingleDevice {
                    device_admission: DeviceAdmissionCapability::Disabled,
                    primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                    additional_issuance_forms: BTreeSet::new(),
                    primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    additional_pq_anchor_forms: BTreeSet::new(),
                    primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
                    additional_recovery_modes: BTreeSet::new(),
                    supports_root_publisher_seed: false,
                    primary_operation: CustodyOperationKind::ProvisionRootAuthority,
                    additional_operations: BTreeSet::new(),
                }),
                ..Default::default()
            },
        ));
    let root_and_readers =
        CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
            CustodyMemberDeclarationInfallibleParamsOverrides::default(),
        ));
    let reader_only =
        CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
            CustodyMemberDeclarationInfallibleParamsOverrides {
                role_topology: Some(CustodyRoleTopologySpec::ReaderOnly {
                    primary_shared_compensable:
                        SharedCompensableOperation::ProvisionDeviceAndEnvelopeSecrets,
                    additional_shared_compensable: BTreeSet::new(),
                    shared_resumable_operations: BTreeSet::from([
                        SharedResumableOperation::FinalizeVerifiedUpgrade,
                    ]),
                    supports_read_operation: true,
                }),
                ..Default::default()
            },
        ));

    // Act
    let valid_boundary =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides::default(),
        ));
    let empty_readable =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                readable_blob_versions: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let empty_outcomes =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                outcome_record_versions: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let empty_ops =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_operations: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let single_root_with_reader =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                multi_device_mode: Some(MultiDeviceCustodyMode::SingleRootOnly),
                ..Default::default()
            },
        ));
    let paired_missing_admission =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                device_admission: Some(DeviceAdmissionCapability::Disabled),
                ..Default::default()
            },
        ));
    let paired_missing_mldsa87 =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Ed25519])),
                ..Default::default()
            },
        ));
    let root_missing_issuance =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_erased_rz_issuance_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let reader_only_with_seed =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_device_roles: Some(BTreeSet::from([DeviceRole::Reader])),
                supported_erased_rz_issuance_forms: Some(BTreeSet::new()),
                supported_pq_anchor_forms: Some(BTreeSet::new()),
                supported_recovery_modes: Some(BTreeSet::new()),
                supports_root_publisher_seed: Some(true),
                supported_operations: Some(BTreeSet::from([
                    CustodyOperationKind::ReadCustodiedMaterial,
                ])),
                ..Default::default()
            },
        ));
    let uncovered_suite =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_recipient_envelope_algebras: Some(BTreeSet::from([
                    RecipientEnvelopeAlgebra::ModuleLweCat5,
                ])),
                supported_upgrade_verification_suites: Some(BTreeSet::from([
                    CredentialForm::BonehBoyenBn254Asset,
                ])),
                ..Default::default()
            },
        ));
    let rotation_missing_guard =
        CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
            CustodyMemberDeclarationConstructorParamsOverrides {
                supported_pq_anchor_forms: Some(BTreeSet::from([
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                ])),
                ..Default::default()
            },
        ));

    // Assert
    assert!(valid_boundary.is_ok());
    assert_eq!(root_single.identifier(), CustodyIdentifier::Keyring);
    assert_eq!(
        root_single.multi_device_mode(),
        MultiDeviceCustodyMode::SingleRootOnly
    );
    assert_eq!(
        root_single.device_admission(),
        DeviceAdmissionCapability::Disabled
    );
    assert!(!root_single.has_fixed_inner_family_selections());
    assert!(!root_and_readers.has_fixed_inner_family_selections());
    assert!(!reader_only.has_fixed_inner_family_selections());
    assert!(reader_only.supported_erased_rz_issuance_forms().is_empty());
    assert!(!reader_only.supports_root_publisher_seed());
    assert_eq!(
        empty_readable,
        Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
            domain: CustodyDeclarationDomain::BlobVersion,
        })
    );
    assert_eq!(
        empty_outcomes,
        Err(CustodyDeclarationError::EmptySupportedOutcomeRecordVersions)
    );
    assert_eq!(
        empty_ops,
        Err(CustodyDeclarationError::EmptySupportedOperations)
    );
    assert_eq!(
        single_root_with_reader,
        Err(
            CustodyDeclarationError::MultiDeviceModeInconsistentWithRoles {
                multi_device_mode: MultiDeviceCustodyMode::SingleRootOnly,
            }
        )
    );
    assert_eq!(
        paired_missing_admission,
        Err(CustodyDeclarationError::PairedReadersRequireAccountDeviceAdmission)
    );
    assert_eq!(
        paired_missing_mldsa87,
        Err(CustodyDeclarationError::PairedReadersRequireMlDsa87SigningSupport)
    );
    assert_eq!(
        root_missing_issuance,
        Err(CustodyDeclarationError::RootDeclarationMissingIssuanceForms)
    );
    assert_eq!(
        reader_only_with_seed,
        Err(CustodyDeclarationError::ReaderOnlyDeclarationForbidsPublisherSeed)
    );
    assert_eq!(
        uncovered_suite,
        Err(
            CustodyDeclarationError::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
                credential_form: CredentialForm::BonehBoyenBn254Asset,
                required_algebra: RecipientEnvelopeAlgebra::ElGamalBn254,
            }
        )
    );
    assert_eq!(
        rotation_missing_guard,
        Err(
            CustodyDeclarationError::ExplicitRotationCapabilityRequiresRotationGuardedAnchorSupport
        )
    );
} // custody_member_declaration_enforces_capabilities_topology_and_role_confinement

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-ERROR-DISPLAY-SECRET-FREE-AND-NO-SOURCE
/// Contract: every CustodyDeclarationError variant formats a distinct non-empty secret-free Display diagnostic, returns None from std::error::Error::source, and is Send + Sync + 'static.
/// Arrange: representative values covering all 47 CustodyDeclarationError variants.
/// Act: format each variant with Display and call std::error::Error::source.
/// Assert: CustodyDeclarationError is Send + Sync + 'static, every Display string is non-empty, and every Error::source returns None.
#[test]
fn custody_declaration_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    assert_send_sync_static::<CustodyDeclarationError>();
    let errors = [
        CustodyDeclarationError::UnknownIdentifierName {
            domain: CustodyDeclarationDomain::DeviceRole,
            unrecognized_name: "delegate".to_owned(),
        },
        CustodyDeclarationError::UnknownWireCode {
            domain: CustodyDeclarationDomain::BlobVersion,
            wire_code: 0_u8,
        },
        CustodyDeclarationError::EmptyBlobHeaderBytes,
        CustodyDeclarationError::BlobHeaderExceedsMaxBytes {
            actual_bytes: 200,
            max_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
        },
        CustodyDeclarationError::UnsupportedBlobVersion { wire_code: 9_u8 },
        CustodyDeclarationError::InvalidBlobHeaderByteLength {
            expected_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
            actual_bytes: 10,
        },
        CustodyDeclarationError::ZeroWrappingKeyGeneration,
        CustodyDeclarationError::ZeroDerivationGeneration,
        CustodyDeclarationError::ZeroWrappingKeyReferenceDigest,
        CustodyDeclarationError::ZeroDerivationSaltDigest,
        CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
        CustodyDeclarationError::WrappingKeyManagedByCredentialStore,
        CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
            record_kind: CustodyRecordKind::HolderSeed,
        },
        CustodyDeclarationError::RootOnlyMaterialRefusedOnReader {
            material_kind: SecretMaterialKind::HolderSeed,
        },
        CustodyDeclarationError::RootOnlyDerivationBranchRefusedOnReader {
            branch: CustodyDerivationBranch::ControlAuthority,
        },
        CustodyDeclarationError::RootOnlyOperationRefusedOnReader {
            operation: CustodyOperationKind::ProvisionRootAuthority,
        },
        CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
            algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        CustodyDeclarationError::PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
            envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        },
        CustodyDeclarationError::NonSecretSingleUseIssuanceRefused,
        CustodyDeclarationError::IssuanceSingleUseScopeMismatch {
            expected_scope: SingleUseScope::AssetScope,
            actual_scope: SingleUseScope::EntitlementScope,
        },
        CustodyDeclarationError::NonIssuanceSecretMaterialInIssuanceSlot {
            actual_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
        },
        CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            scheme_id: SignatureSchemeId::Ed25519,
        },
        CustodyDeclarationError::MissingRootPqAnchorCommitmentForm,
        CustodyDeclarationError::UnexpectedReaderPqAnchorCommitmentForm,
        CustodyDeclarationError::NonMlDsa87ReaderDeviceScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        CustodyDeclarationError::EmptyEnvelopeAlgebraSet,
        CustodyDeclarationError::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
            credential_form: CredentialForm::C12MpCat5Asset,
            required_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
        },
        CustodyDeclarationError::ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
            actual_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        CustodyDeclarationError::NonMlDsa87ExplicitRotationScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        CustodyDeclarationError::ReadOnlyOperationForbidsExecutionIdempotencyScope,
        CustodyDeclarationError::IrreversibleOperationRequiresExecutionIdempotencyScope {
            operation: CustodyOperationKind::ProvisionRootAuthority,
        },
        CustodyDeclarationError::CompensableOperationRequiresFinalizerAndCompensation {
            operation: CustodyOperationKind::ProvisionRootAuthority,
            has_wired_finalizer: true,
            has_wired_compensation: false,
        },
        CustodyDeclarationError::NonCompensableOperationForbidsFinalizerOrCompensation {
            operation: CustodyOperationKind::FinalizeVerifiedUpgrade,
            has_wired_finalizer: true,
            has_wired_compensation: false,
        },
        CustodyDeclarationError::EmptyDeclarationCapabilitySet {
            domain: CustodyDeclarationDomain::DeviceRole,
        },
        CustodyDeclarationError::EmptySupportedOutcomeRecordVersions,
        CustodyDeclarationError::MultiDeviceModeInconsistentWithRoles {
            multi_device_mode: MultiDeviceCustodyMode::SingleRootOnly,
        },
        CustodyDeclarationError::PairedReadersRequireAccountDeviceAdmission,
        CustodyDeclarationError::PairedReadersRequireMlDsa87SigningSupport,
        CustodyDeclarationError::RootDeclarationMissingIssuanceForms,
        CustodyDeclarationError::ReaderOnlyDeclarationForbidsIssuanceForms,
        CustodyDeclarationError::RootDeclarationMissingPqAnchorForms,
        CustodyDeclarationError::ReaderOnlyDeclarationForbidsPqAnchorForms,
        CustodyDeclarationError::RootDeclarationMissingRecoveryModes,
        CustodyDeclarationError::ReaderOnlyDeclarationForbidsRecoveryModes,
        CustodyDeclarationError::ExplicitRotationCapabilityRequiresRotationGuardedAnchorSupport,
        CustodyDeclarationError::ReaderOnlyDeclarationForbidsPublisherSeed,
        CustodyDeclarationError::EmptySupportedOperations,
    ];

    // Act & Assert
    let mut rendered_messages = BTreeSet::new();
    for err in &errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(rendered_messages.insert(rendered));
        assert!(err.source().is_none());
    }
} // custody_declaration_error_display_is_secret_free_and_source_is_none

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-CONFORMANCE-ALL-CHECKS-PASS, BRANCH-CONFORMANCE-REGRESSION-OR-SAMPLE-FAILURE
/// Contract: run_custody_declaration_conformance passes across valid persisted regressions and seeded samples and halts with CustodyDeclarationConformanceError on a failing persisted regression case.
/// Arrange: valid persisted regression cases (valid header and malformed empty header), one intentionally failing regression fixture, and deterministic conformance params.
/// Act: invoke run_custody_declaration_conformance on passing and failing payloads plus mock_run_custody_declaration_conformance through CustodyDeclarationConformanceFn.
/// Assert: passing run returns Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 20 }), failing regression returns Err(ValidHeaderDecodeFailed), and mock runner satisfies CustodyDeclarationConformanceFn.
#[test]
fn conformance_runner_replays_regressions_and_reports_pass_and_failure() {
    // Arrange
    let deps =
        build_custody_declaration_conformance_deps(CustodyDeclarationConformanceDepsOverrides);
    let params = build_custody_declaration_conformance_params(
        CustodyDeclarationConformanceParamsOverrides {
            proptest_cases: Some(8),
            seed: Some([0x7A_u8; 32]),
        },
    );
    let passing_payload = build_custody_declaration_conformance_payload(
        CustodyDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_custody_blob_header_regression_case(
                    CustodyBlobHeaderRegressionCaseOverrides::default(),
                ),
                build_custody_blob_header_regression_case(
                    CustodyBlobHeaderRegressionCaseOverrides {
                        check: Some(
                            CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected,
                        ),
                        header_bytes: Some(Vec::new()),
                    },
                ),
            ]),
        },
    );
    let failing_case =
        build_custody_blob_header_regression_case(CustodyBlobHeaderRegressionCaseOverrides {
            check: Some(CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip),
            header_bytes: Some(vec![0xFF_u8; 4]),
        });
    let failing_payload = build_custody_declaration_conformance_payload(
        CustodyDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![failing_case.clone()]),
        },
    );
    let runner_fn: CustodyDeclarationConformanceFn = run_custody_declaration_conformance;
    let mock_fn: CustodyDeclarationConformanceFn = mock_run_custody_declaration_conformance;

    // Act
    let pass_result = runner_fn(&deps, params, passing_payload);
    let fail_result = runner_fn(&deps, params, failing_payload);
    let mock_result = mock_fn(
        &deps,
        params,
        build_custody_declaration_conformance_payload(
            CustodyDeclarationConformancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        pass_result,
        Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 20 })
    );
    assert_eq!(
        fail_result,
        Err(
            CustodyDeclarationConformanceError::ValidHeaderDecodeFailed {
                check: CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip,
                minimized_regression: failing_case,
                error: CustodyDeclarationError::UnsupportedBlobVersion { wire_code: 0xFF_u8 },
            }
        )
    );
    assert!(mock_result.is_ok());
} // conformance_runner_replays_regressions_and_reports_pass_and_failure
