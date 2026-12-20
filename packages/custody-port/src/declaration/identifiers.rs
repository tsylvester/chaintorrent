//! Closed-set wire-coded identifier tables and boundary `name` / `wire_code` admissions for [`super`].

use super::interface::{
    CompensableRefusalTiming, CompensableRefusalTimingAdmissionReturn, CustodyBlobVersion,
    CustodyBlobVersionAdmissionReturn, CustodyCrashRepetitionBehavior,
    CustodyCrashRepetitionBehaviorAdmissionReturn, CustodyCrossSlotRelation,
    CustodyCrossSlotRelationAdmissionReturn, CustodyDeclarationDomain,
    CustodyDeclarationDomainAdmissionReturn, CustodyDeclarationError, CustodyDerivationBranch,
    CustodyDerivationBranchAdmissionReturn, CustodyFinalityMode,
    CustodyFinalityModeAdmissionReturn, CustodyIdentifier, CustodyIdentifierAdmissionReturn,
    CustodyInheritedProperty, CustodyInheritedPropertyAdmissionReturn, CustodyInputSlot,
    CustodyInputSlotAdmissionReturn, CustodyKdfProfile, CustodyKdfProfileAdmissionReturn,
    CustodyOperationKind, CustodyOperationKindAdmissionReturn, CustodyOutputSlot,
    CustodyOutputSlotAdmissionReturn, CustodyRecordKind, CustodyRecordKindAdmissionReturn,
    CustodyRecoveryMode, CustodyRecoveryModeAdmissionReturn, CustodyUserPresenceMode,
    CustodyUserPresenceModeAdmissionReturn, DeviceAdmissionCapability,
    DeviceAdmissionCapabilityAdmissionReturn, DeviceRole, DeviceRoleAdmissionReturn,
    IdentifierNameOfFn, IdentifierWireCodeOfFn, InternalAdmissionReturn, IssuanceCustodyOrigin,
    IssuanceCustodyOriginAdmissionReturn, MultiDeviceCustodyMode,
    MultiDeviceCustodyModeAdmissionReturn, ReaderCustodyRecordKind,
    ReaderCustodyRecordKindAdmissionReturn, ReaderDerivationBranch,
    ReaderDerivationBranchAdmissionReturn, RecipientEnvelopeAlgebra,
    RecipientEnvelopeAlgebraAdmissionReturn, WrappingKeyProtectionKind,
    WrappingKeyProtectionKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &'static [T],
    name_of: IdentifierNameOfFn<T>,
    domain: CustodyDeclarationDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == name {
            return Ok(variant);
        }
    }
    Err(CustodyDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &'static [T],
    wire_of: IdentifierWireCodeOfFn<T>,
    domain: CustodyDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if wire_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CustodyDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_wire_coded_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( $variant:ident => ($name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed identifier variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits a boundary string into this closed identifier, refusing unknown spellings fail-closed.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code for this closed identifier variant.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into this closed identifier, refusing `0_u8` and unknown codes fail-closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = CustodyDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CustodyDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_identifier!(
    CustodyDeclarationDomain,
    CustodyDeclarationDomainAdmissionReturn,
    CustodyDeclarationDomain::Domain,
    28,
    [
        Domain => ("domain", 1_u8),
        Identifier => ("identifier", 2_u8),
        DeviceRole => ("device_role", 3_u8),
        BlobVersion => ("blob_version", 4_u8),
        RecordKind => ("record_kind", 5_u8),
        ReaderRecordKind => ("reader_record_kind", 6_u8),
        WrappingKeyProtection => ("wrapping_key_protection", 7_u8),
        KdfProfile => ("kdf_profile", 8_u8),
        DerivationBranch => ("derivation_branch", 9_u8),
        ReaderBranch => ("reader_branch", 10_u8),
        RecipientAlgebra => ("recipient_algebra", 11_u8),
        IssuanceOrigin => ("issuance_origin", 12_u8),
        MultiDeviceMode => ("multi_device_mode", 13_u8),
        DeviceAdmission => ("device_admission", 14_u8),
        RecoveryMode => ("recovery_mode", 15_u8),
        UserPresence => ("user_presence", 16_u8),
        FinalityMode => ("finality_mode", 17_u8),
        RefusalTiming => ("refusal_timing", 18_u8),
        CrashRepetition => ("crash_repetition", 19_u8),
        OperationKind => ("operation_kind", 20_u8),
        InputSlot => ("input_slot", 21_u8),
        OutputSlot => ("output_slot", 22_u8),
        InheritedProperty => ("inherited_property", 23_u8),
        CrossSlotRelation => ("cross_slot_relation", 24_u8),
        PrincipalIdForm => ("principal_id_form", 25_u8),
        SigningScheme => ("signing_scheme", 26_u8),
        HandshakeCommitmentForm => ("handshake_commitment_form", 27_u8),
        UpgradeVerificationSuite => ("upgrade_verification_suite", 28_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyIdentifier,
    CustodyIdentifierAdmissionReturn,
    CustodyDeclarationDomain::Identifier,
    1,
    [Keyring => ("keyring", 1_u8)]
);

impl_wire_coded_identifier!(
    DeviceRole,
    DeviceRoleAdmissionReturn,
    CustodyDeclarationDomain::DeviceRole,
    2,
    [Root => ("root", 1_u8), Reader => ("reader", 2_u8)]
);

impl_wire_coded_identifier!(
    CustodyBlobVersion,
    CustodyBlobVersionAdmissionReturn,
    CustodyDeclarationDomain::BlobVersion,
    1,
    [V1 => ("v1", 1_u8)]
);

impl_wire_coded_identifier!(
    CustodyRecordKind,
    CustodyRecordKindAdmissionReturn,
    CustodyDeclarationDomain::RecordKind,
    8,
    [
        HolderSeed => ("holder_seed", 1_u8),
        RootIdentitySigningKey => ("root_identity_signing_key", 2_u8),
        RootPqAnchorKey => ("root_pq_anchor_key", 3_u8),
        PublisherDerivationSeed => ("publisher_derivation_seed", 4_u8),
        ErasedRzIssuanceSecret => ("erased_rz_issuance_secret", 5_u8),
        DeviceMlDsa87SignerKey => ("device_ml_dsa_87_signer_key", 6_u8),
        RecipientEnvelopeSecret => ("recipient_envelope_secret", 7_u8),
        EntitlementEnvelopeRecord => ("entitlement_envelope_record", 8_u8),
    ]
);

impl_wire_coded_identifier!(
    ReaderCustodyRecordKind,
    ReaderCustodyRecordKindAdmissionReturn,
    CustodyDeclarationDomain::ReaderRecordKind,
    3,
    [
        DeviceMlDsa87Signer => ("device_ml_dsa_87_signer", 1_u8),
        RecipientEnvelopeSecret => ("recipient_envelope_secret", 2_u8),
        EntitlementEnvelope => ("entitlement_envelope", 3_u8),
    ]
);

impl_wire_coded_identifier!(
    WrappingKeyProtectionKind,
    WrappingKeyProtectionKindAdmissionReturn,
    CustodyDeclarationDomain::WrappingKeyProtection,
    2,
    [
        OsNativeKeystore => ("os_native_keystore", 1_u8),
        HardwareSecurityModule => ("hardware_security_module", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyKdfProfile,
    CustodyKdfProfileAdmissionReturn,
    CustodyDeclarationDomain::KdfProfile,
    2,
    [
        Kmac256Sp800_185 => ("kmac256_sp800_185", 1_u8),
        Blake3Keyed => ("blake3_keyed", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyDerivationBranch,
    CustodyDerivationBranchAdmissionReturn,
    CustodyDeclarationDomain::DerivationBranch,
    4,
    [
        ControlAuthority => ("control_authority", 1_u8),
        EnvelopeSecrets => ("envelope_secrets", 2_u8),
        PublisherIssuance => ("publisher_issuance", 3_u8),
        DirectWrap => ("direct_wrap", 4_u8),
    ]
);

impl_wire_coded_identifier!(
    ReaderDerivationBranch,
    ReaderDerivationBranchAdmissionReturn,
    CustodyDeclarationDomain::ReaderBranch,
    2,
    [
        EnvelopeSecrets => ("envelope_secrets", 1_u8),
        DirectWrap => ("direct_wrap", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    RecipientEnvelopeAlgebra,
    RecipientEnvelopeAlgebraAdmissionReturn,
    CustodyDeclarationDomain::RecipientAlgebra,
    5,
    [
        ModuleLweCat5 => ("module_lwe_cat5", 1_u8),
        ElGamalBls12_381 => ("elgamal_bls12_381", 2_u8),
        ElGamalBn254 => ("elgamal_bn254", 3_u8),
        DualModuleLweBls12_381 => ("dual_module_lwe_bls12_381", 4_u8),
        ModuleLweCat3 => ("module_lwe_cat3", 5_u8),
    ]
);

impl_wire_coded_identifier!(
    IssuanceCustodyOrigin,
    IssuanceCustodyOriginAdmissionReturn,
    CustodyDeclarationDomain::IssuanceOrigin,
    2,
    [
        PublisherSeedDerived => ("publisher_seed_derived", 1_u8),
        RandomEscrowCustodian => ("random_escrow_custodian", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    MultiDeviceCustodyMode,
    MultiDeviceCustodyModeAdmissionReturn,
    CustodyDeclarationDomain::MultiDeviceMode,
    2,
    [
        SingleRootOnly => ("single_root_only", 1_u8),
        AccountRegistryPairedReaders => ("account_registry_paired_readers", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    DeviceAdmissionCapability,
    DeviceAdmissionCapabilityAdmissionReturn,
    CustodyDeclarationDomain::DeviceAdmission,
    2,
    [
        Disabled => ("disabled", 1_u8),
        AccountSignerAndRoleDelegation => ("account_signer_and_role_delegation", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyRecoveryMode,
    CustodyRecoveryModeAdmissionReturn,
    CustodyDeclarationDomain::RecoveryMode,
    2,
    [
        PreserveBindings => ("preserve_bindings", 1_u8),
        ExplicitRotation => ("explicit_rotation", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyUserPresenceMode,
    CustodyUserPresenceModeAdmissionReturn,
    CustodyDeclarationDomain::UserPresence,
    2,
    [
        InteractiveDaemonConfirmation => ("interactive_daemon_confirmation", 1_u8),
        KeystoreAndDaemonPrompt => ("keystore_and_daemon_prompt", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyFinalityMode,
    CustodyFinalityModeAdmissionReturn,
    CustodyDeclarationDomain::FinalityMode,
    2,
    [
        Compensable => ("compensable", 1_u8),
        Resumable => ("resumable", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CompensableRefusalTiming,
    CompensableRefusalTimingAdmissionReturn,
    CustodyDeclarationDomain::RefusalTiming,
    2,
    [
        PreEffectOnly => ("pre_effect_only", 1_u8),
        MayFollowProvisionalEffect => ("may_follow_provisional_effect", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyCrashRepetitionBehavior,
    CustodyCrashRepetitionBehaviorAdmissionReturn,
    CustodyDeclarationDomain::CrashRepetition,
    2,
    [
        DeduplicatedByKeyAndBlobIdentity => ("deduplicated_by_key_and_blob_identity", 1_u8),
        MayRepeatRequiresPlanAdmission => ("may_repeat_requires_plan_admission", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyOperationKind,
    CustodyOperationKindAdmissionReturn,
    CustodyDeclarationDomain::OperationKind,
    9,
    [
        ProvisionRootAuthority => ("provision_root_authority", 1_u8),
        ProvisionDeviceAndEnvelopeSecrets => ("provision_device_and_envelope_secrets", 2_u8),
        StoreErasedRzIssuanceSecret => ("store_erased_rz_issuance_secret", 3_u8),
        PersistEntitlementEnvelope => ("persist_entitlement_envelope", 4_u8),
        VerifyAndStageInPlaceUpgrade => ("verify_and_stage_in_place_upgrade", 5_u8),
        FinalizeVerifiedUpgrade => ("finalize_verified_upgrade", 6_u8),
        RecoverRootFromHolderSeed => ("recover_root_from_holder_seed", 7_u8),
        PurgeRevokedDeviceCustody => ("purge_revoked_device_custody", 8_u8),
        ReadCustodiedMaterial => ("read_custodied_material", 9_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyInputSlot,
    CustodyInputSlotAdmissionReturn,
    CustodyDeclarationDomain::InputSlot,
    7,
    [
        HolderSeedMaterial => ("holder_seed_material", 1_u8),
        SigningSecretMaterial => ("signing_secret_material", 2_u8),
        RecipientEnvelopeSecret => ("recipient_envelope_secret", 3_u8),
        ErasedRzIssuanceSecret => ("erased_rz_issuance_secret", 4_u8),
        EntitlementEnvelope => ("entitlement_envelope", 5_u8),
        OnChainBindingExpectation => ("on_chain_binding_expectation", 6_u8),
        BlobHeader => ("blob_header", 7_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyOutputSlot,
    CustodyOutputSlotAdmissionReturn,
    CustodyDeclarationDomain::OutputSlot,
    6,
    [
        BlobHeader => ("blob_header", 1_u8),
        HandshakeCommitment => ("handshake_commitment", 2_u8),
        PqAnchorCommitment => ("pq_anchor_commitment", 3_u8),
        RecipientEnvelopePublicKey => ("recipient_envelope_public_key", 4_u8),
        CustodiedMaterialView => ("custodied_material_view", 5_u8),
        UpgradeOrLifecycleReceipt => ("upgrade_or_lifecycle_receipt", 6_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyInheritedProperty,
    CustodyInheritedPropertyAdmissionReturn,
    CustodyDeclarationDomain::InheritedProperty,
    8,
    [
        DeviceRole => ("device_role", 1_u8),
        BlobVersion => ("blob_version", 2_u8),
        PrincipalIdForm => ("principal_id_form", 3_u8),
        HandshakeCommitmentForm => ("handshake_commitment_form", 4_u8),
        PqAnchorCommitmentForm => ("pq_anchor_commitment_form", 5_u8),
        RecipientEnvelopeAlgebra => ("recipient_envelope_algebra", 6_u8),
        CredentialSuite => ("credential_suite", 7_u8),
        EntitlementRecordForms => ("entitlement_record_forms", 8_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyCrossSlotRelation,
    CustodyCrossSlotRelationAdmissionReturn,
    CustodyDeclarationDomain::CrossSlotRelation,
    5,
    [
        RoleAdmitsRecordAndDerivationBranch => ("role_admits_record_and_derivation_branch", 1_u8),
        SigningSchemeAdmittedByHandshakeCommitmentForm => ("signing_scheme_admitted_by_handshake_commitment_form", 2_u8),
        IssuanceSecretMatchesParameterSetDigestSuite => ("issuance_secret_matches_parameter_set_digest_suite", 3_u8),
        HeldEnvelopeSuitesCoveredByRecipientEnvelopeAlgebras => ("held_envelope_suites_covered_by_recipient_envelope_algebras", 4_u8),
        ExplicitRotationRecoveryRequiresRotationGuardedMlDsa87 => ("explicit_rotation_recovery_requires_rotation_guarded_ml_dsa_87", 5_u8),
    ]
);
