//! Unit tests covering fixed keyring member-policy constants, closed-set ordering, `declare_keyring_custody_member` across all role topologies, and `test-support` builders and mocks.

use std::collections::BTreeSet;
use std::fmt::Debug;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyFinalityMode, CustodyIdentifier,
    CustodyKdfProfile, CustodyMemberDeclaration, CustodyMemberDeclarationConstructorParams,
    CustodyOperationKind, CustodyRecordKind, CustodyRecoveryMode, CustodyUserPresenceMode,
    DeviceAdmissionCapability, DeviceRole, MultiDeviceCustodyMode, RecipientEnvelopeAlgebra,
    WrappingKeyProtectionKind,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::settings::{KeyringCustodySettingsOverrides, build_keyring_custody_settings};

use super::{
    DeclareKeyringCustodyMemberFn, KEYRING_CRASH_REPETITION_BEHAVIOR, KEYRING_CUSTODY_IDENTIFIER,
    KEYRING_EMITTED_BLOB_VERSION, KEYRING_EMITTED_OUTCOME_RECORD_VERSION,
    KEYRING_HAS_FIXED_INNER_FAMILY_SELECTIONS, KEYRING_READER_SIGNING_SCHEMES,
    KEYRING_READER_SUPPORTED_OPERATIONS, KEYRING_ROOT_SIGNING_SCHEMES,
    KEYRING_ROOT_SUPPORTED_OPERATIONS, KEYRING_SUPPORTED_FINALITY_MODES,
    KeyringDeclarationDepsOverrides, KeyringDeclarationParamsOverrides,
    KeyringDeclarationPayloadOverrides, build_keyring_custody_member_declaration,
    build_keyring_declaration_deps, build_keyring_declaration_params,
    build_keyring_declaration_payload, declare_keyring_custody_member,
    mock_declare_keyring_custody_member,
};

fn assert_strictly_ascending_closed_set<T, W>(slice: &[T], wire_code_of: fn(T) -> W)
where
    T: Copy + Ord + Debug,
    W: Copy + Ord + Debug,
{
    for pair in slice.windows(2) {
        if let [left, right] = *pair {
            assert!(
                left < right,
                "expected strictly ascending Ord: {left:?} < {right:?}"
            );
            assert!(
                wire_code_of(left) < wire_code_of(right),
                "expected strictly ascending wire_code: {:?} < {:?}",
                wire_code_of(left),
                wire_code_of(right)
            );
        }
    }
    let btree: BTreeSet<T> = slice.iter().copied().collect();
    let ordered: Vec<T> = btree.into_iter().collect();
    assert_eq!(ordered.as_slice(), slice);
}

/// Covers: IW-02, IW-04, IW-05, BRANCH-CLOSED-SET-ORDER
/// Contract: Every fixed keyring closed-set static slice is ordered strictly ascending under derived Ord and wire_code, matching BTreeSet iteration order, and fixed policy constants match documented values.
/// Arrange: fixed keyring member-policy constants and closed-set static slices.
/// Act: inspect adjacent pairs, wire codes, and BTreeSet iteration order on all five closed-set slices and check fixed scalar constants.
/// Assert: every slice is strictly ascending in Ord and wire_code, matches BTreeSet iteration order, includes ReadCustodiedMaterial (9_u8) in both Root and Reader operation sets, and excludes Root-only operations from Reader.
#[test]
fn closed_set_static_slices_are_strictly_ascending_and_match_policy_constants() {
    // Arrange
    let root_only_operations = [
        CustodyOperationKind::ProvisionRootAuthority,
        CustodyOperationKind::StoreErasedRzIssuanceSecret,
        CustodyOperationKind::RecoverRootFromHolderSeed,
    ];

    // Act
    assert_strictly_ascending_closed_set(
        &KEYRING_SUPPORTED_FINALITY_MODES,
        CustodyFinalityMode::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &KEYRING_ROOT_SUPPORTED_OPERATIONS,
        CustodyOperationKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &KEYRING_READER_SUPPORTED_OPERATIONS,
        CustodyOperationKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &KEYRING_ROOT_SIGNING_SCHEMES,
        SignatureSchemeId::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &KEYRING_READER_SIGNING_SCHEMES,
        SignatureSchemeId::wire_code,
    );

    // Assert
    assert_eq!(KEYRING_CUSTODY_IDENTIFIER, CustodyIdentifier::Keyring);
    assert_eq!(KEYRING_CUSTODY_IDENTIFIER.name(), "keyring");
    assert_eq!(KEYRING_CUSTODY_IDENTIFIER.wire_code(), 1_u8);
    assert_eq!(KEYRING_EMITTED_BLOB_VERSION, CustodyBlobVersion::V1);
    assert_eq!(KEYRING_EMITTED_BLOB_VERSION.name(), "v1");
    assert_eq!(KEYRING_EMITTED_BLOB_VERSION.wire_code(), 1_u8);
    assert_eq!(
        KEYRING_EMITTED_OUTCOME_RECORD_VERSION,
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        KEYRING_CRASH_REPETITION_BEHAVIOR,
        CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity
    );
    const {
        assert!(!KEYRING_HAS_FIXED_INNER_FAMILY_SELECTIONS);
    }
    assert_eq!(KEYRING_SUPPORTED_FINALITY_MODES, CustodyFinalityMode::ALL);
    assert_eq!(KEYRING_ROOT_SUPPORTED_OPERATIONS, CustodyOperationKind::ALL);
    assert!(
        KEYRING_ROOT_SUPPORTED_OPERATIONS.contains(&CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert!(
        KEYRING_READER_SUPPORTED_OPERATIONS.contains(&CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert_eq!(
        CustodyOperationKind::ReadCustodiedMaterial.wire_code(),
        9_u8
    );
    for root_op in root_only_operations {
        assert!(!KEYRING_READER_SUPPORTED_OPERATIONS.contains(&root_op));
    }
    assert_eq!(KEYRING_ROOT_SIGNING_SCHEMES, SignatureSchemeId::ALL);
    assert_eq!(KEYRING_READER_SIGNING_SCHEMES, [SignatureSchemeId::MlDsa87]);
} // closed_set_static_slices_are_strictly_ascending_and_match_policy_constants

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-DECLARATION-ROOT-SINGLE-DEVICE
/// Contract: declare_keyring_custody_member projects Root + SingleRootOnly KeyringCustodySettings into an exact CustodyMemberDeclaration with DeviceAdmissionCapability::Disabled, all 9 Root operations, publisher-seed parity, and MemoryOnly/Q17g exclusions.
/// Arrange: Root + SingleRootOnly settings with allow_root_publisher_seed enabled and narrowed KDF/wrapping/presence policy subsets, plus expected CustodyMemberDeclaration built via try_new.
/// Act: invoke declare_keyring_custody_member.
/// Assert: returned declaration equals the expected CustodyMemberDeclaration verbatim and satisfies every RootSingleDevice invariant, ReadCustodiedMaterial (9_u8) inclusion, and MemoryOnly/Q17g exclusion.
#[test]
fn declare_root_single_device_projects_exact_member_declaration() {
    // Arrange
    let settings = build_keyring_custody_settings(KeyringCustodySettingsOverrides {
        device_role: Some(DeviceRole::Root),
        multi_device_mode: Some(MultiDeviceCustodyMode::SingleRootOnly),
        allow_root_publisher_seed: Some(true),
        default_kdf_profile: Some(CustodyKdfProfile::Blake3Keyed),
        allowed_kdf_profiles: Some(BTreeSet::from([CustodyKdfProfile::Blake3Keyed])),
        default_wrapping_key_protection: Some(WrappingKeyProtectionKind::HardwareSecurityModule),
        allowed_wrapping_key_protections: Some(BTreeSet::from([
            WrappingKeyProtectionKind::HardwareSecurityModule,
        ])),
        default_user_presence_mode: Some(CustodyUserPresenceMode::KeystoreAndDaemonPrompt),
        allowed_user_presence_modes: Some(BTreeSet::from([
            CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
        ])),
        ..KeyringCustodySettingsOverrides::default()
    });
    let deps = build_keyring_declaration_deps(KeyringDeclarationDepsOverrides::default());
    let params = build_keyring_declaration_params(KeyringDeclarationParamsOverrides::default());
    let payload =
        build_keyring_declaration_payload(&settings, KeyringDeclarationPayloadOverrides::default());
    let expected = CustodyMemberDeclaration::try_new(CustodyMemberDeclarationConstructorParams {
        identifier: KEYRING_CUSTODY_IDENTIFIER,
        emitted_blob_version: settings.emitted_blob_version(),
        readable_blob_versions: settings.readable_blob_versions().clone(),
        outcome_record_versions: BTreeSet::from([KEYRING_EMITTED_OUTCOME_RECORD_VERSION]),
        supported_device_roles: BTreeSet::from([DeviceRole::Root]),
        multi_device_mode: MultiDeviceCustodyMode::SingleRootOnly,
        device_admission: DeviceAdmissionCapability::Disabled,
        supported_wrapping_protections: settings.allowed_wrapping_key_protections().clone(),
        supported_kdf_profiles: settings.allowed_kdf_profiles().clone(),
        supported_user_presence_modes: settings.allowed_user_presence_modes().clone(),
        supported_signing_schemes: BTreeSet::from(KEYRING_ROOT_SIGNING_SCHEMES),
        supported_principal_id_forms: BTreeSet::from(PrincipalIdFormDescriptor::ALL),
        supported_handshake_commitment_forms: BTreeSet::from(
            HandshakeKeyCommitmentFormDescriptor::ALL,
        ),
        supported_pq_anchor_forms: BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL),
        supported_recipient_envelope_algebras: BTreeSet::from(RecipientEnvelopeAlgebra::ALL),
        supported_erased_rz_issuance_forms: BTreeSet::from(IssuanceSecretFormDescriptor::ALL),
        supported_upgrade_verification_suites: BTreeSet::from(CredentialForm::ALL),
        supported_recovery_modes: BTreeSet::from(CustodyRecoveryMode::ALL),
        supports_root_publisher_seed: true,
        crash_repetition_behavior: KEYRING_CRASH_REPETITION_BEHAVIOR,
        supported_operations: BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS),
    });

    // Act
    let declaration = declare_keyring_custody_member(&deps, params, payload);

    // Assert
    let Ok(expected) = expected else {
        assert!(expected.is_ok(), "expected valid CustodyMemberDeclaration");
        return;
    };
    assert_eq!(declaration, expected);
    assert_eq!(declaration.identifier(), CustodyIdentifier::Keyring);
    assert_eq!(
        declaration.supported_device_roles(),
        &BTreeSet::from([DeviceRole::Root])
    );
    assert_eq!(
        declaration.multi_device_mode(),
        MultiDeviceCustodyMode::SingleRootOnly
    );
    assert_eq!(
        declaration.device_admission(),
        DeviceAdmissionCapability::Disabled
    );
    assert!(declaration.supports_root_publisher_seed());
    assert!(!declaration.has_fixed_inner_family_selections());
    assert_eq!(declaration.supported_operations().len(), 9);
    assert!(
        declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ReadCustodiedMaterial)
    );
    for &algebra in declaration.supported_recipient_envelope_algebras() {
        let env_algebra = algebra.into_envelope_algebra();
        assert_ne!(env_algebra, EnvelopeAlgebraIdentifier::MlKem1024Pairwise);
        assert_ne!(
            env_algebra,
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
        );
    }
    for &issuance_form in declaration.supported_erased_rz_issuance_forms() {
        let secret_form = SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 64,
        };
        let single_use = match issuance_form.identity_scope().to_single_use_scope() {
            SingleUseScope::AssetScope => SingleUseFormDescriptor::AssetScoped { secret_form },
            SingleUseScope::EntitlementScope => {
                SingleUseFormDescriptor::EntitlementScoped { secret_form }
            }
            SingleUseScope::Unscoped => SingleUseFormDescriptor::Unscoped { secret_form },
        };
        assert_eq!(
            single_use
                .secret_form()
                .map(SecretFormDescriptor::custody_class),
            Some(SecretCustodyClass::CustodyProtected)
        );
        assert_eq!(
            CustodyRecordKind::admit_erased_rz_single_use_issuance(
                DeviceRole::Root,
                single_use,
                issuance_form,
            ),
            Ok(secret_form)
        );
    }
} // declare_root_single_device_projects_exact_member_declaration

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-DECLARATION-ROOT-AND-PAIRED-READERS
/// Contract: declare_keyring_custody_member projects Root + AccountRegistryPairedReaders KeyringCustodySettings into an exact CustodyMemberDeclaration admitting Root and Reader roles, AccountSignerAndRoleDelegation, all 9 Root operations, and exact allow_root_publisher_seed propagation.
/// Arrange: Root + AccountRegistryPairedReaders settings with allow_root_publisher_seed false and true, plus expected CustodyMemberDeclaration.
/// Act: invoke declare_keyring_custody_member for both settings.
/// Assert: returned declarations equal expected declarations verbatim, carry {Root, Reader}, AccountSignerAndRoleDelegation, all 9 operations, MlDsa87 signing, and propagate allow_root_publisher_seed faithfully.
#[test]
fn declare_root_and_paired_readers_projects_exact_member_declaration() {
    // Arrange
    let settings_no_pub = build_keyring_custody_settings(KeyringCustodySettingsOverrides {
        device_role: Some(DeviceRole::Root),
        multi_device_mode: Some(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        allow_root_publisher_seed: Some(false),
        ..KeyringCustodySettingsOverrides::default()
    });
    let settings_with_pub = build_keyring_custody_settings(KeyringCustodySettingsOverrides {
        device_role: Some(DeviceRole::Root),
        multi_device_mode: Some(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        allow_root_publisher_seed: Some(true),
        ..KeyringCustodySettingsOverrides::default()
    });
    let deps = build_keyring_declaration_deps(KeyringDeclarationDepsOverrides::default());
    let params = build_keyring_declaration_params(KeyringDeclarationParamsOverrides::default());
    let expected_no_pub =
        CustodyMemberDeclaration::try_new(CustodyMemberDeclarationConstructorParams {
            identifier: KEYRING_CUSTODY_IDENTIFIER,
            emitted_blob_version: settings_no_pub.emitted_blob_version(),
            readable_blob_versions: settings_no_pub.readable_blob_versions().clone(),
            outcome_record_versions: BTreeSet::from([KEYRING_EMITTED_OUTCOME_RECORD_VERSION]),
            supported_device_roles: BTreeSet::from([DeviceRole::Root, DeviceRole::Reader]),
            multi_device_mode: MultiDeviceCustodyMode::AccountRegistryPairedReaders,
            device_admission: DeviceAdmissionCapability::AccountSignerAndRoleDelegation,
            supported_wrapping_protections: settings_no_pub
                .allowed_wrapping_key_protections()
                .clone(),
            supported_kdf_profiles: settings_no_pub.allowed_kdf_profiles().clone(),
            supported_user_presence_modes: settings_no_pub.allowed_user_presence_modes().clone(),
            supported_signing_schemes: BTreeSet::from(KEYRING_ROOT_SIGNING_SCHEMES),
            supported_principal_id_forms: BTreeSet::from(PrincipalIdFormDescriptor::ALL),
            supported_handshake_commitment_forms: BTreeSet::from(
                HandshakeKeyCommitmentFormDescriptor::ALL,
            ),
            supported_pq_anchor_forms: BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL),
            supported_recipient_envelope_algebras: BTreeSet::from(RecipientEnvelopeAlgebra::ALL),
            supported_erased_rz_issuance_forms: BTreeSet::from(IssuanceSecretFormDescriptor::ALL),
            supported_upgrade_verification_suites: BTreeSet::from(CredentialForm::ALL),
            supported_recovery_modes: BTreeSet::from(CustodyRecoveryMode::ALL),
            supports_root_publisher_seed: false,
            crash_repetition_behavior: KEYRING_CRASH_REPETITION_BEHAVIOR,
            supported_operations: BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS),
        });

    // Act
    let decl_no_pub = declare_keyring_custody_member(
        &deps,
        params,
        build_keyring_declaration_payload(
            &settings_no_pub,
            KeyringDeclarationPayloadOverrides::default(),
        ),
    );
    let decl_with_pub = declare_keyring_custody_member(
        &deps,
        params,
        build_keyring_declaration_payload(
            &settings_with_pub,
            KeyringDeclarationPayloadOverrides::default(),
        ),
    );

    // Assert
    let Ok(expected_no_pub) = expected_no_pub else {
        assert!(
            expected_no_pub.is_ok(),
            "expected valid CustodyMemberDeclaration"
        );
        return;
    };
    assert_eq!(decl_no_pub, expected_no_pub);
    assert_eq!(
        decl_no_pub.supported_device_roles(),
        &BTreeSet::from([DeviceRole::Root, DeviceRole::Reader])
    );
    assert_eq!(
        decl_no_pub.multi_device_mode(),
        MultiDeviceCustodyMode::AccountRegistryPairedReaders
    );
    assert_eq!(
        decl_no_pub.device_admission(),
        DeviceAdmissionCapability::AccountSignerAndRoleDelegation
    );
    assert!(!decl_no_pub.supports_root_publisher_seed());
    assert!(decl_with_pub.supports_root_publisher_seed());
    assert!(!decl_no_pub.has_fixed_inner_family_selections());
    assert!(
        decl_no_pub
            .supported_signing_schemes()
            .contains(&SignatureSchemeId::MlDsa87)
    );
    assert!(
        decl_no_pub
            .supported_pq_anchor_forms()
            .contains(&PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    );
    assert_eq!(
        decl_no_pub.supported_operations(),
        &BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS)
    );
} // declare_root_and_paired_readers_projects_exact_member_declaration

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-DECLARATION-READER-ONLY
/// Contract: declare_keyring_custody_member projects DeviceRole::Reader KeyringCustodySettings into an exact ReaderOnly CustodyMemberDeclaration confining Root-only capabilities and operations out while retaining ML-DSA-87 signing and the 6 Reader operations including ReadCustodiedMaterial (9_u8).
/// Arrange: Reader + AccountRegistryPairedReaders settings with allow_root_publisher_seed false, plus expected CustodyMemberDeclaration built via try_new.
/// Act: invoke declare_keyring_custody_member.
/// Assert: returned declaration equals expected declaration verbatim, has empty issuance/pq-anchor/recovery sets, supports_root_publisher_seed == false, supported_signing_schemes == {MlDsa87}, exactly the 6 KEYRING_READER_SUPPORTED_OPERATIONS including ReadCustodiedMaterial, and has_fixed_inner_family_selections() == false.
#[test]
fn declare_reader_only_projects_confined_member_declaration() {
    // Arrange
    let settings = build_keyring_custody_settings(KeyringCustodySettingsOverrides {
        device_role: Some(DeviceRole::Reader),
        multi_device_mode: Some(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        allow_root_publisher_seed: Some(false),
        ..KeyringCustodySettingsOverrides::default()
    });
    let deps = build_keyring_declaration_deps(KeyringDeclarationDepsOverrides::default());
    let params = build_keyring_declaration_params(KeyringDeclarationParamsOverrides::default());
    let payload =
        build_keyring_declaration_payload(&settings, KeyringDeclarationPayloadOverrides::default());
    let expected = CustodyMemberDeclaration::try_new(CustodyMemberDeclarationConstructorParams {
        identifier: KEYRING_CUSTODY_IDENTIFIER,
        emitted_blob_version: settings.emitted_blob_version(),
        readable_blob_versions: settings.readable_blob_versions().clone(),
        outcome_record_versions: BTreeSet::from([KEYRING_EMITTED_OUTCOME_RECORD_VERSION]),
        supported_device_roles: BTreeSet::from([DeviceRole::Reader]),
        multi_device_mode: MultiDeviceCustodyMode::AccountRegistryPairedReaders,
        device_admission: DeviceAdmissionCapability::AccountSignerAndRoleDelegation,
        supported_wrapping_protections: settings.allowed_wrapping_key_protections().clone(),
        supported_kdf_profiles: settings.allowed_kdf_profiles().clone(),
        supported_user_presence_modes: settings.allowed_user_presence_modes().clone(),
        supported_signing_schemes: BTreeSet::from(KEYRING_READER_SIGNING_SCHEMES),
        supported_principal_id_forms: BTreeSet::from(PrincipalIdFormDescriptor::ALL),
        supported_handshake_commitment_forms: BTreeSet::from(
            HandshakeKeyCommitmentFormDescriptor::ALL,
        ),
        supported_pq_anchor_forms: BTreeSet::new(),
        supported_recipient_envelope_algebras: BTreeSet::from(RecipientEnvelopeAlgebra::ALL),
        supported_erased_rz_issuance_forms: BTreeSet::new(),
        supported_upgrade_verification_suites: BTreeSet::from(CredentialForm::ALL),
        supported_recovery_modes: BTreeSet::new(),
        supports_root_publisher_seed: false,
        crash_repetition_behavior: KEYRING_CRASH_REPETITION_BEHAVIOR,
        supported_operations: BTreeSet::from(KEYRING_READER_SUPPORTED_OPERATIONS),
    });

    // Act
    let declaration = declare_keyring_custody_member(&deps, params, payload);

    // Assert
    let Ok(expected) = expected else {
        assert!(expected.is_ok(), "expected valid CustodyMemberDeclaration");
        return;
    };
    assert_eq!(declaration, expected);
    assert_eq!(
        declaration.supported_device_roles(),
        &BTreeSet::from([DeviceRole::Reader])
    );
    assert_eq!(
        declaration.multi_device_mode(),
        MultiDeviceCustodyMode::AccountRegistryPairedReaders
    );
    assert_eq!(
        declaration.device_admission(),
        DeviceAdmissionCapability::AccountSignerAndRoleDelegation
    );
    assert!(!declaration.supports_root_publisher_seed());
    assert!(declaration.supported_erased_rz_issuance_forms().is_empty());
    assert!(declaration.supported_pq_anchor_forms().is_empty());
    assert!(declaration.supported_recovery_modes().is_empty());
    assert_eq!(
        declaration.supported_signing_schemes(),
        &BTreeSet::from([SignatureSchemeId::MlDsa87])
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(KEYRING_READER_SUPPORTED_OPERATIONS)
    );
    assert_eq!(declaration.supported_operations().len(), 6);
    assert!(
        declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert!(!declaration.has_fixed_inner_family_selections());
} // declare_reader_only_projects_confined_member_declaration

/// Covers: IW-02, IW-05, BRANCH-KEYRING-DECLARATION-ROOT-AND-PAIRED-READERS, BRANCH-KEYRING-DECLARATION-READER-ONLY
/// Contract: test-support builders and mock_declare_keyring_custody_member match DeclareKeyringCustodyMemberFn and produce valid CustodyMemberDeclaration values consistent with declare_keyring_custody_member.
/// Arrange: test-support builder overrides and DeclareKeyringCustodyMemberFn function pointer bound to mock_declare_keyring_custody_member.
/// Act: invoke build_keyring_custody_member_declaration for default Root and Reader overrides and invoke mock_declare_keyring_custody_member.
/// Assert: mock returns the exact default RootAndPairedReaders declaration and Reader override builder produces the ReaderOnly declaration.
#[test]
fn test_support_builders_and_mock_match_declared_signature() {
    // Arrange
    let mock_fn: DeclareKeyringCustodyMemberFn = mock_declare_keyring_custody_member;
    let settings = build_keyring_custody_settings(KeyringCustodySettingsOverrides::default());
    let deps = build_keyring_declaration_deps(KeyringDeclarationDepsOverrides::default());
    let params = build_keyring_declaration_params(KeyringDeclarationParamsOverrides::default());
    let payload =
        build_keyring_declaration_payload(&settings, KeyringDeclarationPayloadOverrides::default());

    // Act
    let built_default =
        build_keyring_custody_member_declaration(KeyringCustodySettingsOverrides::default());
    let built_reader = build_keyring_custody_member_declaration(KeyringCustodySettingsOverrides {
        device_role: Some(DeviceRole::Reader),
        multi_device_mode: Some(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        allow_root_publisher_seed: Some(false),
        ..KeyringCustodySettingsOverrides::default()
    });
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(mock_result, built_default);
    assert_eq!(
        built_default.supported_device_roles(),
        &BTreeSet::from([DeviceRole::Root, DeviceRole::Reader])
    );
    assert_eq!(
        built_reader.supported_device_roles(),
        &BTreeSet::from([DeviceRole::Reader])
    );
} // test_support_builders_and_mock_match_declared_signature
