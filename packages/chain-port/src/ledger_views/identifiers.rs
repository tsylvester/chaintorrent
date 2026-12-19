//! Closed domain and chain-member identifier implementations, shared `u8` closed-set macro infrastructure, and `ChainIdentifier` width/form/pricing/capability projections for [`super`].

use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainWordLayout, EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use super::interface::{
    BaseCatalogPricingPolicy, ChainIdentifier, ChainIdentifierAdmissionReturn,
    ChainLedgerViewsDomain, ChainLedgerViewsDomainAdmissionReturn,
};
use super::interface_error::{ChainLedgerViewError, InternalAdmissionReturn};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainLedgerViewsDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainLedgerViewError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainLedgerViewsDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainLedgerViewError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $len:literal,
        [ $( ($variant:ident, $spelling:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $spelling, )+
                }
            }

            /// Admits boundary text into `Self`, refusing unrecognized spellings fail-closed.
            pub fn try_from_name(name: &str) -> $ret {
                $crate::ledger_views::identifiers::admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into `Self`, refusing `0_u8` and unrecognized codes fail-closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                $crate::ledger_views::identifiers::admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = $crate::ledger_views::interface_error::ChainLedgerViewError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = $crate::ledger_views::interface_error::ChainLedgerViewError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}
pub(super) use impl_closed_u8_identifier;

impl_closed_u8_identifier!(
    ChainLedgerViewsDomain,
    ChainLedgerViewsDomainAdmissionReturn,
    ChainLedgerViewsDomain::Domain,
    15,
    [
        (Domain, "domain", 1_u8),
        (ChainMember, "chain_member", 2_u8),
        (
            BaseCatalogPricingPolicy,
            "base_catalog_pricing_policy",
            3_u8
        ),
        (PqPairingPrecompileMode, "pq_pairing_precompile_mode", 4_u8),
        (
            PqUtilityPrecompilePosture,
            "pq_utility_precompile_posture",
            5_u8
        ),
        (PqStarkVerifierPosture, "pq_stark_verifier_posture", 6_u8),
        (
            BFreezeContinuityPosture,
            "b_freeze_continuity_posture",
            7_u8
        ),
        (AuthorizationDecision, "authorization_decision", 8_u8),
        (
            AuthorizationDenialReason,
            "authorization_denial_reason",
            9_u8
        ),
        (
            ParameterSetLifecycleState,
            "parameter_set_lifecycle_state",
            10_u8
        ),
        (
            EntitlementTransitionKind,
            "entitlement_transition_kind",
            11_u8
        ),
        (PaymentLockStatus, "payment_lock_status", 12_u8),
        (GrantRequestStatus, "grant_request_status", 13_u8),
        (SponsorshipQuotaStatus, "sponsorship_quota_status", 14_u8),
        (
            ArchiveEnvelopeSourceKind,
            "archive_envelope_source_kind",
            15_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    ChainIdentifier,
    ChainIdentifierAdmissionReturn,
    ChainLedgerViewsDomain::ChainMember,
    2,
    [(Base, "base", 1_u8), (ChainPq, "chain_pq", 2_u8)]
);

impl ChainIdentifier {
    /// Projects [`ChainFormsIdentifier`] for `self` (`LC04`).
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::Base => ChainFormsIdentifier::Evm,
            Self::ChainPq => ChainFormsIdentifier::Pq,
        }
    }

    /// Projects [`ChainWordLayout`] (`256`-bit EVM words vs `512`-bit `QRVM` words, `LC04`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        match self {
            Self::Base => ChainWordLayout::EvmWords256,
            Self::ChainPq => ChainWordLayout::PqWords512,
        }
    }

    /// Projects [`SuiteChainFormsIdentifier`] for compatibility-suite cross-checks (`LC04`).
    #[must_use]
    pub const fn suite_chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::Base => SuiteChainFormsIdentifier::Evm,
            Self::ChainPq => SuiteChainFormsIdentifier::ChainPq,
        }
    }

    /// Projects principal byte width (`20` on `Base`, `64` on `ChainPq`, `LC04`).
    #[must_use]
    pub const fn principal_byte_width(self) -> usize {
        match self {
            Self::Base => EVM_PRINCIPAL_ID_BYTES,
            Self::ChainPq => BYTES64_IDENTIFIER_BYTES,
        }
    }

    /// Projects [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`, `LC04`).
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Base => PrincipalIdFormDescriptor::EvmBytes20,
            Self::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects entitlement byte width (`32` on `Base`, `64` on `ChainPq`, `LC04`).
    #[must_use]
    pub const fn entitlement_byte_width(self) -> usize {
        match self {
            Self::Base => EVM_UINT256_ENTITLEMENT_ID_BYTES,
            Self::ChainPq => BYTES64_IDENTIFIER_BYTES,
        }
    }

    /// Projects [`EntitlementIdFormDescriptor`] (`EvmUint256` vs `ProtocolBytes64`, `LC04`).
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        match self {
            Self::Base => EntitlementIdFormDescriptor::EvmUint256,
            Self::ChainPq => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects block-hash and `unsigned_txid` byte width (`32` on `Base`, `64` on `ChainPq`).
    #[must_use]
    pub const fn block_and_tx_hash_byte_width(self) -> usize {
        match self {
            Self::Base => EVM_TRANSCRIPT_DIGEST_BYTES,
            Self::ChainPq => PQ_TRANSCRIPT_DIGEST_BYTES,
        }
    }

    /// Projects [`Caip2ChainNamespace`] (`Eip155` vs `ChainPq`).
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::Base => Caip2ChainNamespace::Eip155,
            Self::ChainPq => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Projects [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        match self {
            Self::Base => SignedIntentFormDescriptor::EvmEip712,
            Self::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Projects [`ClaimVoucherFormDescriptor`] (`BaseDualSigned` vs `PqPureMlDsa87`).
    #[must_use]
    pub const fn claim_voucher_form(self) -> ClaimVoucherFormDescriptor {
        match self {
            Self::Base => ClaimVoucherFormDescriptor::BaseDualSigned,
            Self::ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
        }
    }

    /// Returns `true` when `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` event proofs apply (`LC-06`).
    #[must_use]
    pub const fn requires_ct_jmt_and_receipt_proofs(self) -> bool {
        match self {
            Self::Base => false,
            Self::ChainPq => true,
        }
    }

    /// Evaluates whether `(policy, is_priced, disclosure_mode)` satisfies `Base` `$0.00`/dogfood (`LC-03`, `S23`) vs `Chain_PQ` (`S43`) catalog policy.
    #[must_use]
    pub const fn admits_base_catalog_pricing(
        self,
        policy: Option<BaseCatalogPricingPolicy>,
        is_priced: bool,
        disclosure_mode: PlaintextRootDisclosureMode,
    ) -> bool {
        match self {
            Self::Base => match (policy, disclosure_mode) {
                (
                    Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
                    PlaintextRootDisclosureMode::Public,
                ) => !is_priced,
                (
                    Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof),
                    PlaintextRootDisclosureMode::Public,
                ) => true,
                (
                    None,
                    PlaintextRootDisclosureMode::Public
                    | PlaintextRootDisclosureMode::Keyed
                    | PlaintextRootDisclosureMode::Absent,
                )
                | (
                    Some(
                        BaseCatalogPricingPolicy::PublicPlaintextZeroPrice
                        | BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
                    ),
                    PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
                ) => false,
            },
            Self::ChainPq => policy.is_none(),
        }
    }

    /// Evaluates whether `capability_choice` is admitted on `self`, refusing standalone classical `Bls12_381` and `Bn254` on `ChainPq` (`BS29`).
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::Base => match capability_choice {
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
                | AlgebraicCapabilityChoice::ModuleLweCat3 => true,
            },
            Self::ChainPq => match capability_choice {
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::ModuleLweCat3
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => true,
                AlgebraicCapabilityChoice::Bls12_381 | AlgebraicCapabilityChoice::Bn254 => false,
            },
        }
    }
}
