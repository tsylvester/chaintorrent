//! Reusable `test-support` `Option`-override builders for custody blob header, upgrade verification, and output-inheritance types in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    AdmittedHandshakeSchemePair, CustodyBlobHeader, CustodyBlobHeaderConstructorParams,
    CustodyBlobHeaderInfallibleParams, CustodyBlobVersion, CustodyBlobVersionProgression,
    CustodyDerivationBranch, CustodyIdentifier, CustodyInheritedProperty, CustodyInputSlot,
    CustodyKdfProfile, CustodyOutputInheritanceRule, CustodyOutputSlot, CustodyRecordKind,
    DeviceRole, HeldEnvelopeSuiteForms, MIN_CUSTODY_KEY_GENERATION, PqOrHybridHandshakeScheme,
    RecipientEnvelopeAlgebra, RoleScopedRecordAndBranch, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor, UpgradeVerificationFormInfallibleParams,
    VerifiedUpgradeRoleBindings, WrappingKeyProtectionKind,
};

pub(super) const DEFAULT_WRAPPING_KEY_REF_FILL: u8 = 0x31;
pub(super) const DEFAULT_DERIVATION_SALT_FILL: u8 = 0x52;

fn default_wrapping_key_fingerprint() -> InputFingerprint {
    build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([DEFAULT_WRAPPING_KEY_REF_FILL; BYTES64_IDENTIFIER_BYTES]),
        })),
    })
}

fn default_derivation_salt_fingerprint() -> InputFingerprint {
    build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([DEFAULT_DERIVATION_SALT_FILL; BYTES64_IDENTIFIER_BYTES]),
        })),
    })
}

/// Optional field overrides for [`build_custody_blob_header_infallible_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyBlobHeaderInfallibleParamsOverrides {
    /// Optional replacement `blob_version`.
    pub blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `adapter_identifier`.
    pub adapter_identifier: Option<CustodyIdentifier>,
    /// Optional replacement `role_scoped`.
    pub role_scoped: Option<RoleScopedRecordAndBranch>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `wrapping_key_generation`.
    pub wrapping_key_generation: Option<NonZeroU64>,
    /// Optional replacement `derivation_generation`.
    pub derivation_generation: Option<NonZeroU64>,
    /// Optional replacement `wrapping_key_reference_digest`.
    pub wrapping_key_reference_digest: Option<InputFingerprint>,
    /// Optional replacement `derivation_salt_digest`.
    pub derivation_salt_digest: Option<InputFingerprint>,
}

/// Builds a valid [`CustodyBlobHeaderInfallibleParams`] defaulting to `V1` `Keyring` `Root` `HolderSeed`.
#[must_use]
pub fn build_custody_blob_header_infallible_params(
    overrides: CustodyBlobHeaderInfallibleParamsOverrides,
) -> CustodyBlobHeaderInfallibleParams {
    let default_gen =
        NonZeroU64::new(MIN_CUSTODY_KEY_GENERATION).expect("MIN_CUSTODY_KEY_GENERATION is nonzero");
    CustodyBlobHeaderInfallibleParams {
        blob_version: overrides.blob_version.unwrap_or(CustodyBlobVersion::V1),
        adapter_identifier: overrides
            .adapter_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        role_scoped: overrides
            .role_scoped
            .unwrap_or(RoleScopedRecordAndBranch::Root {
                record_kind: CustodyRecordKind::HolderSeed,
                derivation_branch: CustodyDerivationBranch::ControlAuthority,
            }),
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        wrapping_key_generation: overrides.wrapping_key_generation.unwrap_or(default_gen),
        derivation_generation: overrides.derivation_generation.unwrap_or(default_gen),
        wrapping_key_reference_digest: overrides
            .wrapping_key_reference_digest
            .unwrap_or_else(default_wrapping_key_fingerprint),
        derivation_salt_digest: overrides
            .derivation_salt_digest
            .unwrap_or_else(default_derivation_salt_fingerprint),
    }
}

/// Optional field overrides for [`build_custody_blob_header_constructor_params`] and [`build_custody_blob_header`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyBlobHeaderConstructorParamsOverrides {
    /// Optional replacement `blob_version`.
    pub blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `adapter_identifier`.
    pub adapter_identifier: Option<CustodyIdentifier>,
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `record_kind`.
    pub record_kind: Option<CustodyRecordKind>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `derivation_branch`.
    pub derivation_branch: Option<CustodyDerivationBranch>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `wrapping_key_generation`.
    pub wrapping_key_generation: Option<u64>,
    /// Optional replacement `derivation_generation`.
    pub derivation_generation: Option<u64>,
    /// Optional replacement `wrapping_key_reference_digest`.
    pub wrapping_key_reference_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `derivation_salt_digest`.
    pub derivation_salt_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Alias for [`CustodyBlobHeaderConstructorParamsOverrides`].
pub type CustodyBlobHeaderOverrides = CustodyBlobHeaderConstructorParamsOverrides;

/// Builds a valid [`CustodyBlobHeaderConstructorParams`] aligned with `device_role`.
#[must_use]
pub fn build_custody_blob_header_constructor_params(
    overrides: CustodyBlobHeaderConstructorParamsOverrides,
) -> CustodyBlobHeaderConstructorParams {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let (default_record, default_branch) = match device_role {
        DeviceRole::Root => (
            CustodyRecordKind::HolderSeed,
            CustodyDerivationBranch::ControlAuthority,
        ),
        DeviceRole::Reader => (
            CustodyRecordKind::DeviceMlDsa87SignerKey,
            CustodyDerivationBranch::EnvelopeSecrets,
        ),
    };
    CustodyBlobHeaderConstructorParams {
        blob_version: overrides.blob_version.unwrap_or(CustodyBlobVersion::V1),
        adapter_identifier: overrides
            .adapter_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        device_role,
        record_kind: overrides.record_kind.unwrap_or(default_record),
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        derivation_branch: overrides.derivation_branch.unwrap_or(default_branch),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        wrapping_key_generation: overrides
            .wrapping_key_generation
            .unwrap_or(MIN_CUSTODY_KEY_GENERATION),
        derivation_generation: overrides
            .derivation_generation
            .unwrap_or(MIN_CUSTODY_KEY_GENERATION),
        wrapping_key_reference_digest: overrides
            .wrapping_key_reference_digest
            .unwrap_or([DEFAULT_WRAPPING_KEY_REF_FILL; BYTES64_IDENTIFIER_BYTES]),
        derivation_salt_digest: overrides
            .derivation_salt_digest
            .unwrap_or([DEFAULT_DERIVATION_SALT_FILL; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Builds a valid [`CustodyBlobHeader`] via [`CustodyBlobHeader::try_new`].
#[must_use]
pub fn build_custody_blob_header(overrides: CustodyBlobHeaderOverrides) -> CustodyBlobHeader {
    CustodyBlobHeader::try_new(build_custody_blob_header_constructor_params(overrides)).expect(
        "built CustodyBlobHeaderConstructorParams satisfy role, generation, and digest invariants",
    )
}

/// Optional field overrides for [`build_held_envelope_suite_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HeldEnvelopeSuiteFormsOverrides {
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `recipient_algebra`.
    pub recipient_algebra: Option<RecipientEnvelopeAlgebra>,
    /// Optional replacement `public_key_form`.
    pub public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement `secret_key_form`.
    pub secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement `envelope_form`.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `transient_memory_only_credential_form`.
    pub transient_memory_only_credential_form: Option<CredentialProductFormDescriptor>,
}

/// Builds a valid [`HeldEnvelopeSuiteForms`] aligned with `credential_form`.
#[must_use]
pub fn build_held_envelope_suite_forms(
    overrides: HeldEnvelopeSuiteFormsOverrides,
) -> HeldEnvelopeSuiteForms {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let recipient_algebra = overrides
        .recipient_algebra
        .unwrap_or_else(|| RecipientEnvelopeAlgebra::for_credential_form(credential_form));
    HeldEnvelopeSuiteForms {
        credential_form,
        recipient_algebra,
        public_key_form: overrides
            .public_key_form
            .unwrap_or_else(|| recipient_algebra.public_key_form()),
        secret_key_form: overrides
            .secret_key_form
            .unwrap_or_else(|| recipient_algebra.secret_key_form()),
        envelope_form: overrides.envelope_form.unwrap_or_else(|| {
            EnvelopeProductFormDescriptor::from_credential_form(credential_form)
        }),
        transient_memory_only_credential_form: overrides
            .transient_memory_only_credential_form
            .unwrap_or_else(|| {
                CredentialProductFormDescriptor::from_credential_form(credential_form)
            }),
    }
}

/// Optional field overrides for [`build_upgrade_verification_form_infallible_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeVerificationFormInfallibleParamsOverrides {
    /// Optional replacement `version_progression`.
    pub version_progression: Option<CustodyBlobVersionProgression>,
    /// Optional replacement `role_bindings`.
    pub role_bindings: Option<VerifiedUpgradeRoleBindings>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `primary_envelope_algebra`.
    pub primary_envelope_algebra: Option<RecipientEnvelopeAlgebra>,
    /// Optional replacement `additional_envelope_algebras`.
    pub additional_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
    /// Optional replacement `held_envelope_suites`.
    pub held_envelope_suites: Option<BTreeSet<CredentialForm>>,
}

/// Builds a valid [`UpgradeVerificationFormInfallibleParams`] defaulting to `Root` `V1 -> V1` `C12MpCat5Asset`.
#[must_use]
pub fn build_upgrade_verification_form_infallible_params(
    overrides: UpgradeVerificationFormInfallibleParamsOverrides,
) -> UpgradeVerificationFormInfallibleParams {
    UpgradeVerificationFormInfallibleParams {
        version_progression: overrides
            .version_progression
            .unwrap_or(CustodyBlobVersionProgression::V1ToV1),
        role_bindings: overrides
            .role_bindings
            .unwrap_or(VerifiedUpgradeRoleBindings::Root {
                handshake_scheme: AdmittedHandshakeSchemePair::PostQuantumOrHybrid(
                    PqOrHybridHandshakeScheme::MlDsa87,
                ),
                pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }),
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        primary_envelope_algebra: overrides
            .primary_envelope_algebra
            .unwrap_or(RecipientEnvelopeAlgebra::ModuleLweCat5),
        additional_envelope_algebras: overrides.additional_envelope_algebras.unwrap_or_default(),
        held_envelope_suites: overrides
            .held_envelope_suites
            .unwrap_or_else(|| BTreeSet::from([CredentialForm::C12MpCat5Asset])),
    }
}

/// Optional field overrides for [`build_upgrade_verification_form_constructor_params`] and [`build_upgrade_verification_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeVerificationFormConstructorParamsOverrides {
    /// Optional replacement `source_blob_version`.
    pub source_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `target_blob_version`.
    pub target_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `handshake_commitment_form`.
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement `signing_scheme`.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `pq_anchor_commitment_form`.
    pub pq_anchor_commitment_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement `envelope_algebras`.
    pub envelope_algebras: Option<BTreeSet<EnvelopeAlgebraIdentifier>>,
    /// Optional replacement `held_envelope_suites`.
    pub held_envelope_suites: Option<BTreeSet<CredentialForm>>,
}

/// Alias for [`UpgradeVerificationFormConstructorParamsOverrides`].
pub type UpgradeVerificationFormOverrides = UpgradeVerificationFormConstructorParamsOverrides;

/// Builds a valid [`UpgradeVerificationFormConstructorParams`] aligned with `device_role`.
#[must_use]
pub fn build_upgrade_verification_form_constructor_params(
    overrides: UpgradeVerificationFormConstructorParamsOverrides,
) -> UpgradeVerificationFormConstructorParams {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let default_anchor = match device_role {
        DeviceRole::Root => Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        DeviceRole::Reader => None,
    };
    UpgradeVerificationFormConstructorParams {
        source_blob_version: overrides
            .source_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        target_blob_version: overrides
            .target_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        device_role,
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        pq_anchor_commitment_form: overrides
            .pq_anchor_commitment_form
            .unwrap_or(default_anchor),
        envelope_algebras: overrides
            .envelope_algebras
            .unwrap_or_else(|| BTreeSet::from([EnvelopeAlgebraIdentifier::ModuleLweCat5])),
        held_envelope_suites: overrides
            .held_envelope_suites
            .unwrap_or_else(|| BTreeSet::from([CredentialForm::C12MpCat5Asset])),
    }
}

/// Builds a valid [`UpgradeVerificationFormDescriptor`] via [`UpgradeVerificationFormDescriptor::try_new`].
#[must_use]
pub fn build_upgrade_verification_form_descriptor(
    overrides: UpgradeVerificationFormOverrides,
) -> UpgradeVerificationFormDescriptor {
    UpgradeVerificationFormDescriptor::try_new(build_upgrade_verification_form_constructor_params(
        overrides,
    ))
    .expect("built UpgradeVerificationFormConstructorParams satisfy upgrade invariants")
}

/// Optional field overrides for [`build_custody_output_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyOutputInheritanceRuleOverrides {
    /// Optional replacement `output_slot`.
    pub output_slot: Option<CustodyOutputSlot>,
    /// Optional replacement `inherited_property`.
    pub inherited_property: Option<CustodyInheritedProperty>,
    /// Optional replacement `source_input_slot`.
    pub source_input_slot: Option<CustodyInputSlot>,
}

/// Builds a valid [`CustodyOutputInheritanceRule`].
#[must_use]
pub fn build_custody_output_inheritance_rule(
    overrides: CustodyOutputInheritanceRuleOverrides,
) -> CustodyOutputInheritanceRule {
    CustodyOutputInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(CustodyOutputSlot::BlobHeader),
        inherited_property: overrides
            .inherited_property
            .unwrap_or(CustodyInheritedProperty::DeviceRole),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(CustodyInputSlot::HolderSeedMaterial),
    }
}
