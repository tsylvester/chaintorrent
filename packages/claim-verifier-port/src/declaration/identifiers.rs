//! Implementations of the thirteen parameterless closed identifiers, their policy projections, and operation form-descriptor projections for [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, CLAIM_VOUCHER_SCHEMA_TAG, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimSetEstablishmentPolicyAdmissionReturn,
    ClaimVerifierCrashRepetitionMode, ClaimVerifierCrashRepetitionModeAdmissionReturn,
    ClaimVerifierDeclarationSetSlot, ClaimVerifierDeclarationSetSlotAdmissionReturn,
    ClaimVerifierDomain, ClaimVerifierDomainAdmissionReturn, ClaimVerifierFinalityMode,
    ClaimVerifierFinalityModeAdmissionReturn, ClaimVerifierIdentifier,
    ClaimVerifierIdentifierAdmissionReturn, ClaimVerifierInputFormDescriptor,
    ClaimVerifierOperationKind, ClaimVerifierOperationKindAdmissionReturn,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierSlotRelation,
    ClaimVerifierSlotRelationAdmissionReturn, ClaimVerifierTransientFailureKind,
    ClaimVerifierTransientFailureKindAdmissionReturn, ClaimVerifierVoucherVersion,
    ClaimVerifierVoucherVersionAdmissionReturn, VerifierKeyFormDescriptor,
    VerifierKeyFormDescriptorAdmissionReturn, VerifierKeyStatus, VerifierKeyStatusAdmissionReturn,
    VoucherReplayKeyingPolicy, VoucherReplayKeyingPolicyAdmissionReturn,
};
use super::interface_error::ClaimVerifierDeclarationError;

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants of this identifier in strictly ascending `Ord` and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling of this identifier variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero `u8` wire code of this identifier variant (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling matching one variant in [`Self::ALL`], failing closed on unknown text.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(ClaimVerifierDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a nonzero boundary `u8` wire code matching one variant in [`Self::ALL`], failing closed on `0_u8` or unknown codes.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $( $code => Ok(Self::$variant), )+
                    _ => Err(ClaimVerifierDeclarationError::UnknownU8WireCode {
                        domain: $domain,
                        wire_code,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ClaimVerifierDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ClaimVerifierDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    ClaimVerifierDomain,
    ClaimVerifierDomainAdmissionReturn,
    ClaimVerifierDomain::Domain,
    13,
    [
        (Domain, "domain", 1_u8),
        (MemberIdentifier, "member_identifier", 2_u8),
        (OperationKind, "operation_kind", 3_u8),
        (VoucherVersion, "voucher_version", 4_u8),
        (VerifierKeyStatus, "verifier_key_status", 5_u8),
        (VerifierKeyForm, "verifier_key_form", 6_u8),
        (ReplayKeyingPolicy, "replay_keying_policy", 7_u8),
        (ClaimSetPolicy, "claim_set_policy", 8_u8),
        (SlotRelation, "slot_relation", 9_u8),
        (FinalityMode, "finality_mode", 10_u8),
        (CrashRepetition, "crash_repetition", 11_u8),
        (TransientFailure, "transient_failure", 12_u8),
        (DeclarationSetSlot, "declaration_set_slot", 13_u8),
    ]
);

impl_closed_identifier!(
    ClaimVerifierIdentifier,
    ClaimVerifierIdentifierAdmissionReturn,
    ClaimVerifierDomain::MemberIdentifier,
    1,
    [(Attestor, "attestor", 1_u8)]
);

impl_closed_identifier!(
    ClaimVerifierOperationKind,
    ClaimVerifierOperationKindAdmissionReturn,
    ClaimVerifierDomain::OperationKind,
    3,
    [
        (RequestVoucher, "request_voucher", 1_u8),
        (QueryKeys, "query_keys", 2_u8),
        (VerifyVoucher, "verify_voucher", 3_u8),
    ]
);

impl_closed_identifier!(
    ClaimVerifierVoucherVersion,
    ClaimVerifierVoucherVersionAdmissionReturn,
    ClaimVerifierDomain::VoucherVersion,
    1,
    [(CtClaimVoucherV1, "ct_claim_voucher_v1", 1_u8)]
);

impl ClaimVerifierVoucherVersion {
    /// Returns the protocol schema tag (`b"CT-CLAIM-VOUCHER-V1"`) framed ahead of unsigned voucher preimages (`PC-03`).
    #[must_use]
    pub const fn schema_tag(self) -> &'static [u8] {
        match self {
            Self::CtClaimVoucherV1 => CLAIM_VOUCHER_SCHEMA_TAG,
        }
    }

    /// Returns the mandatory `FIPS 204` `ML-DSA-87` signing context (`b"chaintorrent.claim-voucher.v1"`) (`PC-03`).
    #[must_use]
    pub const fn mldsa87_signing_context(self) -> &'static [u8] {
        match self {
            Self::CtClaimVoucherV1 => CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT,
        }
    }
}

impl_closed_identifier!(
    VerifierKeyStatus,
    VerifierKeyStatusAdmissionReturn,
    ClaimVerifierDomain::VerifierKeyStatus,
    3,
    [
        (Active, "active", 1_u8),
        (Rotated, "rotated", 2_u8),
        (Revoked, "revoked", 3_u8),
    ]
);

impl VerifierKeyStatus {
    /// Returns `true` solely when this verifier key status permits issuing new claim vouchers (`Active`).
    #[must_use]
    pub const fn admits_issuance(self) -> bool {
        match self {
            Self::Active => true,
            Self::Rotated | Self::Revoked => false,
        }
    }

    /// Returns `true` for `Active`, `allow_rotated` for `Rotated`, and unconditionally `false` for `Revoked` (`PC-07`).
    #[must_use]
    pub const fn admits_verification(self, allow_rotated: bool) -> bool {
        match self {
            Self::Active => true,
            Self::Rotated => allow_rotated,
            Self::Revoked => false,
        }
    }
}

impl_closed_identifier!(
    VerifierKeyFormDescriptor,
    VerifierKeyFormDescriptorAdmissionReturn,
    ClaimVerifierDomain::VerifierKeyForm,
    3,
    [
        (MlDsa87Primary, "ml_dsa_87_primary", 1_u8),
        (BaseDualClassical, "base_dual_classical", 2_u8),
        (BoundSchemeAlternate, "bound_scheme_alternate", 3_u8),
    ]
);

impl VerifierKeyFormDescriptor {
    /// Returns whether `scheme_id` is admitted by this verifier key form descriptor (`PC-07`).
    #[must_use]
    pub const fn admits_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        match self {
            Self::MlDsa87Primary => match scheme_id {
                SignatureSchemeId::MlDsa87 => true,
                SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
            Self::BaseDualClassical => match scheme_id {
                SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => true,
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => false,
            },
            Self::BoundSchemeAlternate => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => true,
            },
        }
    }
}

impl_closed_identifier!(
    VoucherReplayKeyingPolicy,
    VoucherReplayKeyingPolicyAdmissionReturn,
    ClaimVerifierDomain::ReplayKeyingPolicy,
    1,
    [(ExplicitVoucherNonce, "explicit_voucher_nonce", 1_u8)]
);

impl VoucherReplayKeyingPolicy {
    /// Returns [`ReplayKeyingModeIdentifier::VoucherIdentifier`], enforcing strict signature-byte independence (`X33`).
    #[must_use]
    pub const fn replay_keying_mode(self) -> ReplayKeyingModeIdentifier {
        match self {
            Self::ExplicitVoucherNonce => ReplayKeyingModeIdentifier::VoucherIdentifier,
        }
    }
}

impl_closed_identifier!(
    ClaimSetEstablishmentPolicy,
    ClaimSetEstablishmentPolicyAdmissionReturn,
    ClaimVerifierDomain::ClaimSetPolicy,
    1,
    [(
        UpstreamMetadataAtVerification,
        "upstream_metadata_at_verification",
        1_u8
    )]
);

impl_closed_identifier!(
    ClaimVerifierSlotRelation,
    ClaimVerifierSlotRelationAdmissionReturn,
    ClaimVerifierDomain::SlotRelation,
    6,
    [
        (
            NamespaceMatchesVoucherAndPrincipal,
            "namespace_matches_voucher_and_principal",
            1_u8
        ),
        (
            ClaimantDistinctFromRegistry,
            "claimant_distinct_from_registry",
            2_u8
        ),
        (
            VoucherWindowWithinKeyValidity,
            "voucher_window_within_key_validity",
            3_u8
        ),
        (
            KeyStatusAdmitsOperation,
            "key_status_admits_operation",
            4_u8
        ),
        (
            DualVoucherDistinctAttestorKeys,
            "dual_voucher_distinct_attestor_keys",
            5_u8
        ),
        (
            ExplicitNonceDeduplication,
            "explicit_nonce_deduplication",
            6_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimVerifierFinalityMode,
    ClaimVerifierFinalityModeAdmissionReturn,
    ClaimVerifierDomain::FinalityMode,
    1,
    [(NonIrreversible, "non_irreversible", 1_u8)]
);

impl_closed_identifier!(
    ClaimVerifierCrashRepetitionMode,
    ClaimVerifierCrashRepetitionModeAdmissionReturn,
    ClaimVerifierDomain::CrashRepetition,
    1,
    [(IdempotentWithoutCustody, "idempotent_without_custody", 1_u8)]
);

impl_closed_identifier!(
    ClaimVerifierTransientFailureKind,
    ClaimVerifierTransientFailureKindAdmissionReturn,
    ClaimVerifierDomain::TransientFailure,
    3,
    [
        (TransportTimeout, "transport_timeout", 1_u8),
        (EndpointUnavailable, "endpoint_unavailable", 2_u8),
        (RateLimited, "rate_limited", 3_u8),
    ]
);

impl_closed_identifier!(
    ClaimVerifierDeclarationSetSlot,
    ClaimVerifierDeclarationSetSlotAdmissionReturn,
    ClaimVerifierDomain::DeclarationSetSlot,
    11,
    [
        (Operation, "operation", 1_u8),
        (VoucherVersion, "voucher_version", 2_u8),
        (VoucherForm, "voucher_form", 3_u8),
        (ProofClass, "proof_class", 4_u8),
        (Caip2Namespace, "caip2_namespace", 5_u8),
        (PrincipalForm, "principal_form", 6_u8),
        (VerifierKeyForm, "verifier_key_form", 7_u8),
        (TlsProfileForm, "tls_profile_form", 8_u8),
        (ProofMaterialForm, "proof_material_form", 9_u8),
        (SlotRelation, "slot_relation", 10_u8),
        (SignatureScheme, "signature_scheme", 11_u8),
    ]
);

impl ClaimVerifierInputFormDescriptor {
    /// Projects the [`ClaimVerifierOperationKind`] corresponding to this input form variant.
    #[must_use]
    pub const fn operation_kind(self) -> ClaimVerifierOperationKind {
        match self {
            Self::VoucherRequest(_) => ClaimVerifierOperationKind::RequestVoucher,
            Self::KeyQuery(_) => ClaimVerifierOperationKind::QueryKeys,
            Self::VoucherVerification(_) => ClaimVerifierOperationKind::VerifyVoucher,
        }
    }

    /// Projects the carried [`Caip2ChainNamespace`] across all input form variants.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::VoucherRequest(form) => form.caip2_namespace,
            Self::KeyQuery(form) => form.caip2_namespace,
            Self::VoucherVerification(form) => form.caip2_namespace,
        }
    }

    /// Projects the carried [`PrincipalIdFormDescriptor`] across all input form variants.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::VoucherRequest(form) => form.principal_form,
            Self::KeyQuery(form) => form.principal_form,
            Self::VoucherVerification(form) => form.principal_form,
        }
    }
}

impl ClaimVerifierOutputFormDescriptor {
    /// Projects the [`ClaimVerifierOperationKind`] corresponding to this output form variant.
    #[must_use]
    pub const fn operation_kind(self) -> ClaimVerifierOperationKind {
        match self {
            Self::IssuedVoucher(_) => ClaimVerifierOperationKind::RequestVoucher,
            Self::QueriedKeys(_) => ClaimVerifierOperationKind::QueryKeys,
            Self::VerifiedVoucher(_) => ClaimVerifierOperationKind::VerifyVoucher,
        }
    }

    /// Projects the carried [`Caip2ChainNamespace`] across all output form variants.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::IssuedVoucher(form) => form.caip2_namespace,
            Self::QueriedKeys(form) => form.caip2_namespace,
            Self::VerifiedVoucher(form) => form.caip2_namespace,
        }
    }

    /// Projects the carried [`PrincipalIdFormDescriptor`] across all output form variants.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::IssuedVoucher(form) => form.principal_form,
            Self::QueriedKeys(form) => form.principal_form,
            Self::VerifiedVoucher(form) => form.principal_form,
        }
    }
}
