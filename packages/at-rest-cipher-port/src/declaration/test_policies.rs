//! Unit tests for `DeviceCustodyRole` keyring secret admission, `AtRestErasureReason` purpose admission, and `AtRestKeyBindingMode` session-key validation.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCustodyPurpose,
    AtRestErasureReason, AtRestKeyBindingMode, DeviceCustodyRole,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ROLE-KEYRING-REFUSES-MEMORY-ONLY, BRANCH-ROLE-KEYRING-ADMITS-ROOT-CUSTODY-PROTECTED, BRANCH-ROLE-KEYRING-ADMITS-READER-DEVICE-AND-ENVELOPE, BRANCH-ROLE-KEYRING-REFUSES-READER-ROOT-CONFINED-SECRETS
/// Contract: DeviceCustodyRole::admits_secret_material_in_keyring refuses all MemoryOnly kinds on both roles, admits all seven CustodyProtected kinds on Root, and confines Reader strictly to IdentitySigningKey, RecipientEnvelopeSecret, and WrappingKey.
/// Arrange: SecretMaterialKind::ALL evaluated across DeviceCustodyRole::Root and DeviceCustodyRole::Reader.
/// Act: collect admitted SecretMaterialKind sets for Root and Reader.
/// Assert: Root admits all 7 CustodyProtected kinds and 0 MemoryOnly kinds; Reader admits exactly {IdentitySigningKey, RecipientEnvelopeSecret, WrappingKey} and refuses {HolderSeed, PostQuantumAnchorKey, IssuanceSecret, PublisherDerivationSeed}.
#[test]
fn device_custody_role_enforces_memory_only_and_reader_keyring_isolation() {
    // Arrange
    let all_kinds = SecretMaterialKind::ALL;

    // Act
    let root_admitted: BTreeSet<SecretMaterialKind> = all_kinds
        .into_iter()
        .filter(|k| DeviceCustodyRole::Root.admits_secret_material_in_keyring(*k))
        .collect();
    let reader_admitted: BTreeSet<SecretMaterialKind> = all_kinds
        .into_iter()
        .filter(|k| DeviceCustodyRole::Reader.admits_secret_material_in_keyring(*k))
        .collect();

    // Assert
    assert_eq!(
        root_admitted,
        BTreeSet::from([
            SecretMaterialKind::IdentitySigningKey,
            SecretMaterialKind::PostQuantumAnchorKey,
            SecretMaterialKind::RecipientEnvelopeSecret,
            SecretMaterialKind::IssuanceSecret,
            SecretMaterialKind::HolderSeed,
            SecretMaterialKind::PublisherDerivationSeed,
            SecretMaterialKind::WrappingKey,
        ])
    );
    assert_eq!(
        reader_admitted,
        BTreeSet::from([
            SecretMaterialKind::IdentitySigningKey,
            SecretMaterialKind::RecipientEnvelopeSecret,
            SecretMaterialKind::WrappingKey,
        ])
    );
    assert!(
        !DeviceCustodyRole::Reader
            .admits_secret_material_in_keyring(SecretMaterialKind::HolderSeed)
    );
    assert!(
        !DeviceCustodyRole::Reader
            .admits_secret_material_in_keyring(SecretMaterialKind::PostQuantumAnchorKey)
    );
    assert!(
        !DeviceCustodyRole::Reader
            .admits_secret_material_in_keyring(SecretMaterialKind::IssuanceSecret)
    );
    assert!(
        !DeviceCustodyRole::Reader
            .admits_secret_material_in_keyring(SecretMaterialKind::PublisherDerivationSeed)
    );
    assert!(
        !DeviceCustodyRole::Root
            .admits_secret_material_in_keyring(SecretMaterialKind::DecryptedCredential)
    );
    assert!(
        !DeviceCustodyRole::Reader
            .admits_secret_material_in_keyring(SecretMaterialKind::EphemeralPairingSecret)
    );
} // device_custody_role_enforces_memory_only_and_reader_keyring_isolation

/// Covers: CR-07@v2, BRANCH-ERASURE-REASON-ADMITTED, BRANCH-ERASURE-REASON-REFUSED
/// Contract: AtRestErasureReason::is_admitted_for_purpose admits valid lifecycle transitions per custody purpose and rejects cross-purpose mismatches.
/// Arrange: all five AtRestErasureReason variants paired with all four AtRestCustodyPurpose variants.
/// Act: collect the admitted AtRestCustodyPurpose set for each AtRestErasureReason variant across AtRestCustodyPurpose::ALL.
/// Assert: CompensationPurged holds across all four purposes, Claimed holds outside HolderKeyring, LeaseExpired holds only on InFlightLease/SettledOutcomeSlot, DeviceRevoked holds only on HolderKeyring/PairwiseReaderSync, and UpgradeRetired holds solely on HolderKeyring.
#[test]
fn erasure_reason_admits_only_purpose_compatible_transitions() {
    // Arrange
    let purposes = AtRestCustodyPurpose::ALL;
    let admitted_for = |reason: AtRestErasureReason| -> BTreeSet<AtRestCustodyPurpose> {
        purposes
            .into_iter()
            .filter(|purpose| reason.is_admitted_for_purpose(*purpose))
            .collect()
    };

    // Act
    let compensation_purposes = admitted_for(AtRestErasureReason::CompensationPurged);
    let claimed_purposes = admitted_for(AtRestErasureReason::Claimed);
    let expired_purposes = admitted_for(AtRestErasureReason::LeaseExpired);
    let revoked_purposes = admitted_for(AtRestErasureReason::DeviceRevoked);
    let upgrade_purposes = admitted_for(AtRestErasureReason::UpgradeRetired);

    // Assert
    assert_eq!(compensation_purposes, BTreeSet::from(purposes));
    assert_eq!(
        claimed_purposes,
        BTreeSet::from([
            AtRestCustodyPurpose::InFlightLease,
            AtRestCustodyPurpose::SettledOutcomeSlot,
            AtRestCustodyPurpose::PairwiseReaderSync,
        ])
    );
    assert_eq!(
        expired_purposes,
        BTreeSet::from([
            AtRestCustodyPurpose::InFlightLease,
            AtRestCustodyPurpose::SettledOutcomeSlot,
        ])
    );
    assert_eq!(
        revoked_purposes,
        BTreeSet::from([
            AtRestCustodyPurpose::HolderKeyring,
            AtRestCustodyPurpose::PairwiseReaderSync,
        ])
    );
    assert_eq!(
        upgrade_purposes,
        BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])
    );
} // erasure_reason_admits_only_purpose_compatible_transitions

/// Covers: CR-07@v2, IW-05@v2, BRANCH-KEY-BINDING-HOLDER-MANAGED-NONE, BRANCH-KEY-BINDING-HOLDER-MANAGED-UNEXPECTED-KEY, BRANCH-KEY-BINDING-PAIRWISE-MISSING-KEY, BRANCH-KEY-BINDING-PAIRWISE-INVALID-KEY-FORM, BRANCH-KEY-BINDING-PAIRWISE-ZERO-KEY-BYTES, BRANCH-KEY-BINDING-PAIRWISE-VALID
/// Contract: AtRestKeyBindingMode requires None under HolderManagedSlot and a non-zero 32-byte DerivedKeyMaterial or WrappingKey SecretWrapper under PairwiseSessionDerived.
/// Arrange: valid 32-byte DerivedKeyMaterial and WrappingKey SecretWrappers, a 16-byte DerivedKeyMaterial, a 32-byte HolderSeed, and an all-zero 32-byte DerivedKeyMaterial.
/// Act: evaluate validate_session_key_form and validate_session_key across HolderManagedSlot and PairwiseSessionDerived.
/// Assert: HolderManagedSlot admits None and refuses Some with UnexpectedPairwiseSessionKeyForm; PairwiseSessionDerived refuses None, wrong width/kind, and zero bytes, and borrows &[u8; 32] on valid non-zero keys.
#[test]
fn key_binding_mode_validates_session_key_presence_form_and_nonzero_bytes() {
    // Arrange
    let valid_derived_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let valid_wrap_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let wrong_len_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 16,
    };
    let wrong_kind_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let valid_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(valid_derived_form),
        secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(valid_wrap_form),
        secret_bytes: Some(vec![0_u8; AT_REST_AES_256_KEY_BYTES]),
    });

    // Act
    let holder_none = AtRestKeyBindingMode::HolderManagedSlot.validate_session_key(None);
    let holder_some =
        AtRestKeyBindingMode::HolderManagedSlot.validate_session_key(Some(&valid_key));
    let pairwise_none =
        AtRestKeyBindingMode::PairwiseSessionDerived.validate_session_key_form(None);
    let pairwise_bad_len = AtRestKeyBindingMode::PairwiseSessionDerived
        .validate_session_key_form(Some(wrong_len_form));
    let pairwise_bad_kind = AtRestKeyBindingMode::PairwiseSessionDerived
        .validate_session_key_form(Some(wrong_kind_form));
    let pairwise_zero =
        AtRestKeyBindingMode::PairwiseSessionDerived.validate_session_key(Some(&zero_key));
    let pairwise_valid_form = AtRestKeyBindingMode::PairwiseSessionDerived
        .validate_session_key_form(Some(valid_wrap_form));
    let pairwise_valid_key =
        AtRestKeyBindingMode::PairwiseSessionDerived.validate_session_key(Some(&valid_key));

    // Assert
    assert_eq!(holder_none, Ok(None));
    assert_eq!(
        holder_some,
        Err(AtRestCipherDeclarationError::UnexpectedPairwiseSessionKeyForm)
    );
    assert_eq!(
        pairwise_none,
        Err(AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm)
    );
    assert_eq!(
        pairwise_bad_len,
        Err(
            AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm {
                secret_form: wrong_len_form,
            }
        )
    );
    assert_eq!(
        pairwise_bad_kind,
        Err(
            AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm {
                secret_form: wrong_kind_form,
            }
        )
    );
    assert_eq!(
        pairwise_zero,
        Err(AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes)
    );
    assert_eq!(pairwise_valid_form, Ok(Some(valid_wrap_form)));
    assert_eq!(
        pairwise_valid_key,
        Ok(Some(&[0x7E_u8; AT_REST_AES_256_KEY_BYTES]))
    );
} // key_binding_mode_validates_session_key_presence_form_and_nonzero_bytes
