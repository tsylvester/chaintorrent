//! Closed domain, encoding-version, member, suite, operation, role, purpose, key-binding, target, erasure, and declaration identifier implementations for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
};
use protocol_products::envelope_and_pop_forms::{AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES};

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherDomain,
    AtRestCipherDomainAdmissionReturn, AtRestCipherEncodingVersion,
    AtRestCipherEncodingVersionAdmissionReturn, AtRestCipherFinalityMode,
    AtRestCipherFinalityModeAdmissionReturn, AtRestCipherIdentifier,
    AtRestCipherIdentifierAdmissionReturn, AtRestCipherOperation,
    AtRestCipherOperationAdmissionReturn, AtRestCipherSuiteIdentifier,
    AtRestCipherSuiteIdentifierAdmissionReturn, AtRestCiphertextFormKind,
    AtRestCiphertextFormKindAdmissionReturn, AtRestCrashRepetitionPolicy,
    AtRestCrashRepetitionPolicyAdmissionReturn, AtRestCustodyPurpose,
    AtRestCustodyPurposeAdmissionReturn, AtRestErasureReason, AtRestErasureReasonAdmissionReturn,
    AtRestErasureReceiptFormKind, AtRestErasureReceiptFormKindAdmissionReturn,
    AtRestInnerDependencyKind, AtRestInnerDependencyKindAdmissionReturn, AtRestKeyBindingMode,
    AtRestKeyBindingModeAdmissionReturn, AtRestPlaintextTargetKind,
    AtRestPlaintextTargetKindAdmissionReturn, AtRestSessionKeyFormValidationReturn,
    AtRestSessionKeyValidationReturn, AtRestSlotRelationRule,
    AtRestSlotRelationRuleAdmissionReturn, DeviceCustodyRole, DeviceCustodyRoleAdmissionReturn,
    InternalAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: AtRestCipherDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_fn(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: AtRestCipherDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_fn(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $domain:expr,
        $ret:ty,
        $count:expr,
        [ $( $variant:ident => ($name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = AtRestCipherDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = AtRestCipherDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    AtRestCipherDomain,
    AtRestCipherDomain::Domain,
    AtRestCipherDomainAdmissionReturn,
    17,
    [
        Domain => ("domain", 1_u8),
        EncodingVersion => ("encoding_version", 2_u8),
        MemberIdentifier => ("member_identifier", 3_u8),
        CipherSuite => ("cipher_suite", 4_u8),
        Operation => ("operation", 5_u8),
        DeviceRole => ("device_role", 6_u8),
        CustodyPurpose => ("custody_purpose", 7_u8),
        KeyBindingMode => ("key_binding_mode", 8_u8),
        PlaintextTargetKind => ("plaintext_target_kind", 9_u8),
        ErasureReason => ("erasure_reason", 10_u8),
        FinalityMode => ("finality_mode", 11_u8),
        CrashRepetition => ("crash_repetition", 12_u8),
        SlotRelation => ("slot_relation", 13_u8),
        InnerDependency => ("inner_dependency", 14_u8),
        ContextForm => ("context_form", 15_u8),
        CiphertextFormKind => ("ciphertext_form_kind", 16_u8),
        ErasureReceiptFormKind => ("erasure_receipt_form_kind", 17_u8),
    ]
);

impl_closed_identifier!(
    AtRestCipherEncodingVersion,
    AtRestCipherDomain::EncodingVersion,
    AtRestCipherEncodingVersionAdmissionReturn,
    1,
    [V1 => ("v1", 1_u8)]
);

impl_closed_identifier!(
    AtRestCipherIdentifier,
    AtRestCipherDomain::MemberIdentifier,
    AtRestCipherIdentifierAdmissionReturn,
    1,
    [Aes256Gcm => ("aes_256_gcm", 1_u8)]
);

impl_closed_identifier!(
    AtRestCipherSuiteIdentifier,
    AtRestCipherDomain::CipherSuite,
    AtRestCipherSuiteIdentifierAdmissionReturn,
    1,
    [Aes256Gcm96Nonce128Tag => ("aes_256_gcm_96_nonce_128_tag", 1_u8)]
);

impl_closed_identifier!(
    AtRestCipherOperation,
    AtRestCipherDomain::Operation,
    AtRestCipherOperationAdmissionReturn,
    3,
    [
        Seal => ("seal", 1_u8),
        Open => ("open", 2_u8),
        Erase => ("erase", 3_u8),
    ]
);

impl_closed_identifier!(
    DeviceCustodyRole,
    AtRestCipherDomain::DeviceRole,
    DeviceCustodyRoleAdmissionReturn,
    2,
    [
        Root => ("root", 1_u8),
        Reader => ("reader", 2_u8),
    ]
);

impl_closed_identifier!(
    AtRestCustodyPurpose,
    AtRestCipherDomain::CustodyPurpose,
    AtRestCustodyPurposeAdmissionReturn,
    4,
    [
        HolderKeyring => ("holder_keyring", 1_u8),
        InFlightLease => ("in_flight_lease", 2_u8),
        SettledOutcomeSlot => ("settled_outcome_slot", 3_u8),
        PairwiseReaderSync => ("pairwise_reader_sync", 4_u8),
    ]
);

impl_closed_identifier!(
    AtRestKeyBindingMode,
    AtRestCipherDomain::KeyBindingMode,
    AtRestKeyBindingModeAdmissionReturn,
    2,
    [
        HolderManagedSlot => ("holder_managed_slot", 1_u8),
        PairwiseSessionDerived => ("pairwise_session_derived", 2_u8),
    ]
);

impl_closed_identifier!(
    AtRestPlaintextTargetKind,
    AtRestCipherDomain::PlaintextTargetKind,
    AtRestPlaintextTargetKindAdmissionReturn,
    12,
    [
        SecretBuffer => ("secret_buffer", 1_u8),
        SingleUseBuffer => ("single_use_buffer", 2_u8),
        EnvelopeSecretKey => ("envelope_secret_key", 3_u8),
        IssuanceSecret => ("issuance_secret", 4_u8),
        AllocatedDeploymentId => ("allocated_deployment_id", 5_u8),
        SignedIntent => ("signed_intent", 6_u8),
        ClaimVoucher => ("claim_voucher", 7_u8),
        DecryptedCredential => ("decrypted_credential", 8_u8),
        ReissueWitness => ("reissue_witness", 9_u8),
        EncapsulatedKey => ("encapsulated_key", 10_u8),
        PieceGroupKey => ("piece_group_key", 11_u8),
        WrapCoins => ("wrap_coins", 12_u8),
    ]
);

impl_closed_identifier!(
    AtRestErasureReason,
    AtRestCipherDomain::ErasureReason,
    AtRestErasureReasonAdmissionReturn,
    5,
    [
        Claimed => ("claimed", 1_u8),
        LeaseExpired => ("lease_expired", 2_u8),
        DeviceRevoked => ("device_revoked", 3_u8),
        UpgradeRetired => ("upgrade_retired", 4_u8),
        CompensationPurged => ("compensation_purged", 5_u8),
    ]
);

impl_closed_identifier!(
    AtRestCipherFinalityMode,
    AtRestCipherDomain::FinalityMode,
    AtRestCipherFinalityModeAdmissionReturn,
    3,
    [
        Compensable => ("compensable", 1_u8),
        Resumable => ("resumable", 2_u8),
        Terminal => ("terminal", 3_u8),
    ]
);

impl_closed_identifier!(
    AtRestCrashRepetitionPolicy,
    AtRestCipherDomain::CrashRepetition,
    AtRestCrashRepetitionPolicyAdmissionReturn,
    2,
    [
        FreshNoncePerSealIdempotentErase => ("fresh_nonce_per_seal_idempotent_erase", 1_u8),
        StoreLeaseFenced => ("store_lease_fenced", 2_u8),
    ]
);

impl_closed_identifier!(
    AtRestSlotRelationRule,
    AtRestCipherDomain::SlotRelation,
    AtRestSlotRelationRuleAdmissionReturn,
    4,
    [
        PlaintextAdmittedForContext => ("plaintext_admitted_for_context", 1_u8),
        CiphertextMatchesContextAndSuite => ("ciphertext_matches_context_and_suite", 2_u8),
        SessionKeyWidthMatchesSuite => ("session_key_width_matches_suite", 3_u8),
        ErasureReasonAdmittedForPurpose => ("erasure_reason_admitted_for_purpose", 4_u8),
    ]
);

impl_closed_identifier!(
    AtRestInnerDependencyKind,
    AtRestCipherDomain::InnerDependency,
    AtRestInnerDependencyKindAdmissionReturn,
    2,
    [
        ProcessEntropy => ("process_entropy", 1_u8),
        ProcessClock => ("process_clock", 2_u8),
    ]
);

impl_closed_identifier!(
    AtRestCiphertextFormKind,
    AtRestCipherDomain::CiphertextFormKind,
    AtRestCiphertextFormKindAdmissionReturn,
    4,
    [
        HolderKeyringBlob => ("holder_keyring_blob", 1_u8),
        InFlightLeaseRecord => ("in_flight_lease_record", 2_u8),
        SettledOutcomeRecordSlot => ("settled_outcome_record_slot", 3_u8),
        PairwiseEnvelopeSyncPayload => ("pairwise_envelope_sync_payload", 4_u8),
    ]
);

impl_closed_identifier!(
    AtRestErasureReceiptFormKind,
    AtRestCipherDomain::ErasureReceiptFormKind,
    AtRestErasureReceiptFormKindAdmissionReturn,
    4,
    [
        HolderKeyring => ("holder_keyring", 1_u8),
        InFlightLease => ("in_flight_lease", 2_u8),
        SettledOutcomeSlot => ("settled_outcome_slot", 3_u8),
        PairwiseReaderSync => ("pairwise_reader_sync", 4_u8),
    ]
);

impl AtRestCipherIdentifier {
    /// Projects the authenticated symmetric cipher suite implemented by this member.
    #[must_use]
    pub const fn suite(self) -> AtRestCipherSuiteIdentifier {
        match self {
            Self::Aes256Gcm => AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        }
    }
}

impl AtRestCipherSuiteIdentifier {
    /// Fixed symmetric key width in bytes (`32`).
    #[must_use]
    pub const fn key_byte_length(self) -> usize {
        match self {
            Self::Aes256Gcm96Nonce128Tag => AT_REST_AES_256_KEY_BYTES,
        }
    }

    /// Fixed AEAD nonce width in bytes (`12`).
    #[must_use]
    pub const fn nonce_byte_length(self) -> usize {
        match self {
            Self::Aes256Gcm96Nonce128Tag => AES_256_GCM_NONCE_BYTES,
        }
    }

    /// Fixed AEAD authentication-tag width in bytes (`16`).
    #[must_use]
    pub const fn tag_byte_length(self) -> usize {
        match self {
            Self::Aes256Gcm96Nonce128Tag => AES_256_GCM_TAG_BYTES,
        }
    }
}

impl DeviceCustodyRole {
    /// Evaluates whether `material_kind` may be persisted in an at-rest keyring on this device role (`CR-07`, `IW-05`).
    #[must_use]
    pub const fn admits_secret_material_in_keyring(
        self,
        material_kind: SecretMaterialKind,
    ) -> bool {
        match material_kind.custody_class() {
            SecretCustodyClass::MemoryOnly => false,
            SecretCustodyClass::CustodyProtected => match self {
                Self::Root => true,
                Self::Reader => match material_kind {
                    SecretMaterialKind::IdentitySigningKey
                    | SecretMaterialKind::RecipientEnvelopeSecret
                    | SecretMaterialKind::WrappingKey => true,
                    SecretMaterialKind::HolderSeed
                    | SecretMaterialKind::PostQuantumAnchorKey
                    | SecretMaterialKind::IssuanceSecret
                    | SecretMaterialKind::PublisherDerivationSeed
                    | SecretMaterialKind::DecryptedCredential
                    | SecretMaterialKind::PieceGroupKey
                    | SecretMaterialKind::VerificationSecret
                    | SecretMaterialKind::CipherState
                    | SecretMaterialKind::EphemeralPairingSecret
                    | SecretMaterialKind::TrapdoorSetupIntermediate
                    | SecretMaterialKind::ProtocolWitness
                    | SecretMaterialKind::DerivedKeyMaterial
                    | SecretMaterialKind::EntropyDraw => false,
                },
            },
        }
    }
}

impl AtRestCustodyPurpose {
    /// Projects the symmetric key-binding mode governing this custody purpose.
    #[must_use]
    pub const fn key_binding_mode(self) -> AtRestKeyBindingMode {
        match self {
            Self::HolderKeyring | Self::InFlightLease | Self::SettledOutcomeSlot => {
                AtRestKeyBindingMode::HolderManagedSlot
            }
            Self::PairwiseReaderSync => AtRestKeyBindingMode::PairwiseSessionDerived,
        }
    }
}

fn is_valid_session_key_material(kind: SecretMaterialKind) -> bool {
    match kind {
        SecretMaterialKind::DerivedKeyMaterial | SecretMaterialKind::WrappingKey => true,
        SecretMaterialKind::IdentitySigningKey
        | SecretMaterialKind::PostQuantumAnchorKey
        | SecretMaterialKind::RecipientEnvelopeSecret
        | SecretMaterialKind::IssuanceSecret
        | SecretMaterialKind::HolderSeed
        | SecretMaterialKind::PublisherDerivationSeed
        | SecretMaterialKind::DecryptedCredential
        | SecretMaterialKind::PieceGroupKey
        | SecretMaterialKind::VerificationSecret
        | SecretMaterialKind::CipherState
        | SecretMaterialKind::EphemeralPairingSecret
        | SecretMaterialKind::TrapdoorSetupIntermediate
        | SecretMaterialKind::ProtocolWitness
        | SecretMaterialKind::EntropyDraw => false,
    }
}

impl AtRestKeyBindingMode {
    /// Validates optional pairwise session-key form descriptor against this key-binding mode.
    pub fn validate_session_key_form(
        self,
        session_key_form: Option<SecretFormDescriptor>,
    ) -> AtRestSessionKeyFormValidationReturn {
        match (self, session_key_form) {
            (Self::HolderManagedSlot, None) => Ok(None),
            (Self::HolderManagedSlot, Some(_)) => {
                Err(AtRestCipherDeclarationError::UnexpectedPairwiseSessionKeyForm)
            }
            (Self::PairwiseSessionDerived, None) => {
                Err(AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm)
            }
            (Self::PairwiseSessionDerived, Some(secret_form)) => {
                if secret_form.declared_byte_length() != AT_REST_AES_256_KEY_BYTES
                    || !is_valid_session_key_material(secret_form.material_kind())
                {
                    return Err(
                        AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm { secret_form },
                    );
                }
                Ok(Some(secret_form))
            }
        }
    }

    /// Validates optional pairwise session-key wrapper and borrows its non-zero `32`-byte key array.
    pub fn validate_session_key<'a>(
        self,
        session_key: Option<&'a SecretWrapper>,
    ) -> AtRestSessionKeyValidationReturn<'a> {
        match (self, session_key) {
            (Self::HolderManagedSlot, None) => Ok(None),
            (Self::HolderManagedSlot, Some(_)) => {
                Err(AtRestCipherDeclarationError::UnexpectedPairwiseSessionKeyForm)
            }
            (Self::PairwiseSessionDerived, None) => {
                Err(AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm)
            }
            (Self::PairwiseSessionDerived, Some(secret)) => {
                let _ = self.validate_session_key_form(Some(secret.form_descriptor()))?;
                let bytes: &'a [u8; AT_REST_AES_256_KEY_BYTES] =
                    secret.expose_secret_bytes().try_into().map_err(|_| {
                        AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm {
                            secret_form: secret.form_descriptor(),
                        }
                    })?;
                if *bytes == [0_u8; AT_REST_AES_256_KEY_BYTES] {
                    return Err(AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes);
                }
                Ok(Some(bytes))
            }
        }
    }
}

impl AtRestPlaintextTargetKind {
    /// Reports whether this target kind is unconditionally memory-only across every variant (`CR-07`, `IW-05`).
    #[must_use]
    pub const fn is_always_memory_only(self) -> bool {
        match self {
            Self::DecryptedCredential
            | Self::ReissueWitness
            | Self::EncapsulatedKey
            | Self::PieceGroupKey
            | Self::WrapCoins => true,
            Self::SecretBuffer
            | Self::SingleUseBuffer
            | Self::EnvelopeSecretKey
            | Self::IssuanceSecret
            | Self::AllocatedDeploymentId
            | Self::SignedIntent
            | Self::ClaimVoucher => false,
        }
    }
}

impl AtRestErasureReason {
    /// Evaluates whether this lifecycle erasure transition is admitted for `purpose`.
    #[must_use]
    pub const fn is_admitted_for_purpose(self, purpose: AtRestCustodyPurpose) -> bool {
        match (self, purpose) {
            (
                Self::CompensationPurged,
                AtRestCustodyPurpose::HolderKeyring
                | AtRestCustodyPurpose::InFlightLease
                | AtRestCustodyPurpose::SettledOutcomeSlot
                | AtRestCustodyPurpose::PairwiseReaderSync,
            )
            | (
                Self::Claimed,
                AtRestCustodyPurpose::InFlightLease
                | AtRestCustodyPurpose::SettledOutcomeSlot
                | AtRestCustodyPurpose::PairwiseReaderSync,
            )
            | (
                Self::LeaseExpired,
                AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot,
            )
            | (
                Self::DeviceRevoked,
                AtRestCustodyPurpose::HolderKeyring | AtRestCustodyPurpose::PairwiseReaderSync,
            )
            | (Self::UpgradeRetired, AtRestCustodyPurpose::HolderKeyring) => true,
            (Self::Claimed | Self::LeaseExpired, AtRestCustodyPurpose::HolderKeyring)
            | (Self::LeaseExpired, AtRestCustodyPurpose::PairwiseReaderSync)
            | (
                Self::DeviceRevoked,
                AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot,
            )
            | (
                Self::UpgradeRetired,
                AtRestCustodyPurpose::InFlightLease
                | AtRestCustodyPurpose::SettledOutcomeSlot
                | AtRestCustodyPurpose::PairwiseReaderSync,
            ) => false,
        }
    }
}
