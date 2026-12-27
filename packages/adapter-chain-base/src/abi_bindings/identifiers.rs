//! Closed-set identifier tables, canonical snake-case spellings, nonzero wire codes, selectors, and precompile metadata for [`super`].

use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;

use super::interface::{
    BaseAbiBindingError, BaseAbiDomain, BaseAbiDomainAdmissionReturn, BaseAbiFunctionKind,
    BaseAbiFunctionKindAdmissionReturn, BaseContractKind, BaseContractKindAdmissionReturn,
    BaseStageOnePricingCode, BaseStageOnePricingCodeAdmissionReturn, EVM_FUNCTION_SELECTOR_BYTES,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: BaseAbiDomain,
    candidate: &str,
) -> Result<T, BaseAbiBindingError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(BaseAbiBindingError::UnknownIdentifierName { domain })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: BaseAbiDomain,
    wire_code: u8,
) -> Result<T, BaseAbiBindingError> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(BaseAbiBindingError::UnknownWireCode { domain, wire_code })
}

pub(super) const fn low_byte_precompile_address(last_byte: u8) -> [u8; EVM_PRINCIPAL_ID_BYTES] {
    let mut address = [0_u8; EVM_PRINCIPAL_ID_BYTES];
    address[19] = last_byte;
    address
}

impl BaseAbiDomain {
    /// Complete ordered slice of all six closed [`BaseAbiDomain`] variants.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::Contract,
        Self::Function,
        Self::PricingPolicy,
        Self::Precompile,
        Self::ProductError,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Contract => "contract",
            Self::Function => "function",
            Self::PricingPolicy => "pricing_policy",
            Self::Precompile => "precompile",
            Self::ProductError => "product_error",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::Contract => 2,
            Self::Function => 3,
            Self::PricingPolicy => 4,
            Self::Precompile => 5,
            Self::ProductError => 6,
        }
    }

    /// Admits boundary text into its owning [`BaseAbiDomain`] variant.
    pub fn try_from_name(name: &str) -> BaseAbiDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseAbiDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseAbiDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for BaseAbiDomain {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BaseAbiDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseAbiDomain {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BaseAbiDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseContractKind {
    /// Complete ordered slice of all fourteen closed [`BaseContractKind`] variants.
    pub const ALL: [Self; 14] = [
        Self::ParameterSets,
        Self::PairingLib,
        Self::DeliveryVerifier,
        Self::IdentityAccount,
        Self::Binding,
        Self::Registry,
        Self::Erc721Entitlement,
        Self::EnvelopeKeys,
        Self::Locks,
        Self::Escrow,
        Self::Claims,
        Self::VerifierKeys,
        Self::P256AttestationVerifier,
        Self::AdapterRegistry,
    ];

    /// Total canonical lowercase snake-case spelling for this closed contract identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSets => "parameter_sets",
            Self::PairingLib => "pairing_lib",
            Self::DeliveryVerifier => "delivery_verifier",
            Self::IdentityAccount => "identity_account",
            Self::Binding => "binding",
            Self::Registry => "registry",
            Self::Erc721Entitlement => "erc721_entitlement",
            Self::EnvelopeKeys => "envelope_keys",
            Self::Locks => "locks",
            Self::Escrow => "escrow",
            Self::Claims => "claims",
            Self::VerifierKeys => "verifier_keys",
            Self::P256AttestationVerifier => "p256_attestation_verifier",
            Self::AdapterRegistry => "adapter_registry",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSets => 1,
            Self::PairingLib => 2,
            Self::DeliveryVerifier => 3,
            Self::IdentityAccount => 4,
            Self::Binding => 5,
            Self::Registry => 6,
            Self::Erc721Entitlement => 7,
            Self::EnvelopeKeys => 8,
            Self::Locks => 9,
            Self::Escrow => 10,
            Self::Claims => 11,
            Self::VerifierKeys => 12,
            Self::P256AttestationVerifier => 13,
            Self::AdapterRegistry => 14,
        }
    }

    /// Admits boundary text into its owning [`BaseContractKind`] variant.
    pub fn try_from_name(name: &str) -> BaseContractKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, BaseAbiDomain::Contract, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseContractKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseContractKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseAbiDomain::Contract,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseContractKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BaseContractKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseContractKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BaseContractKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseAbiFunctionKind {
    /// Complete ordered slice of all sixteen closed [`BaseAbiFunctionKind`] variants.
    pub const ALL: [Self; 16] = [
        Self::BindIdentityAccount,
        Self::RotatePqKeyCommitment,
        Self::ExecuteSignedIntent,
        Self::RegisterEnvelopeKey,
        Self::RegisterDeployment,
        Self::ReadDeploymentView,
        Self::VerifyAndSettleDelivery,
        Self::EvaluateAuthorizationBatch,
        Self::ReadEntitlementState,
        Self::CreateOrWithdrawLock,
        Self::RegisterEscrowDeployment,
        Self::RedeemClaimVoucher,
        Self::ReadVerifierKeyState,
        Self::VerifyP256Attestation,
        Self::ResolveAdapterBinding,
        Self::ReadParameterSetStatus,
    ];

    /// Total canonical lowercase snake-case spelling for this closed ABI function identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BindIdentityAccount => "bind_identity_account",
            Self::RotatePqKeyCommitment => "rotate_pq_key_commitment",
            Self::ExecuteSignedIntent => "execute_signed_intent",
            Self::RegisterEnvelopeKey => "register_envelope_key",
            Self::RegisterDeployment => "register_deployment",
            Self::ReadDeploymentView => "read_deployment_view",
            Self::VerifyAndSettleDelivery => "verify_and_settle_delivery",
            Self::EvaluateAuthorizationBatch => "evaluate_authorization_batch",
            Self::ReadEntitlementState => "read_entitlement_state",
            Self::CreateOrWithdrawLock => "create_or_withdraw_lock",
            Self::RegisterEscrowDeployment => "register_escrow_deployment",
            Self::RedeemClaimVoucher => "redeem_claim_voucher",
            Self::ReadVerifierKeyState => "read_verifier_key_state",
            Self::VerifyP256Attestation => "verify_p256_attestation",
            Self::ResolveAdapterBinding => "resolve_adapter_binding",
            Self::ReadParameterSetStatus => "read_parameter_set_status",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=16_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BindIdentityAccount => 1,
            Self::RotatePqKeyCommitment => 2,
            Self::ExecuteSignedIntent => 3,
            Self::RegisterEnvelopeKey => 4,
            Self::RegisterDeployment => 5,
            Self::ReadDeploymentView => 6,
            Self::VerifyAndSettleDelivery => 7,
            Self::EvaluateAuthorizationBatch => 8,
            Self::ReadEntitlementState => 9,
            Self::CreateOrWithdrawLock => 10,
            Self::RegisterEscrowDeployment => 11,
            Self::RedeemClaimVoucher => 12,
            Self::ReadVerifierKeyState => 13,
            Self::VerifyP256Attestation => 14,
            Self::ResolveAdapterBinding => 15,
            Self::ReadParameterSetStatus => 16,
        }
    }

    /// Owning private `contracts/evm` Solidity counterpart contract.
    #[must_use]
    pub const fn contract(self) -> BaseContractKind {
        match self {
            Self::BindIdentityAccount => BaseContractKind::Binding,
            Self::RotatePqKeyCommitment | Self::ExecuteSignedIntent => {
                BaseContractKind::IdentityAccount
            }
            Self::RegisterEnvelopeKey => BaseContractKind::EnvelopeKeys,
            Self::RegisterDeployment | Self::ReadDeploymentView => BaseContractKind::Registry,
            Self::VerifyAndSettleDelivery => BaseContractKind::DeliveryVerifier,
            Self::EvaluateAuthorizationBatch | Self::ReadEntitlementState => {
                BaseContractKind::Erc721Entitlement
            }
            Self::CreateOrWithdrawLock => BaseContractKind::Locks,
            Self::RegisterEscrowDeployment => BaseContractKind::Escrow,
            Self::RedeemClaimVoucher => BaseContractKind::Claims,
            Self::ReadVerifierKeyState => BaseContractKind::VerifierKeys,
            Self::VerifyP256Attestation => BaseContractKind::P256AttestationVerifier,
            Self::ResolveAdapterBinding => BaseContractKind::AdapterRegistry,
            Self::ReadParameterSetStatus => BaseContractKind::ParameterSets,
        }
    }

    /// Deterministic `4`-byte `keccak256` Solidity function selector prefix.
    #[must_use]
    pub const fn selector(self) -> [u8; EVM_FUNCTION_SELECTOR_BYTES] {
        match self {
            Self::BindIdentityAccount => [0x11, 0x01, 0xA1, 0x01],
            Self::RotatePqKeyCommitment => [0x11, 0x02, 0xA2, 0x02],
            Self::ExecuteSignedIntent => [0x11, 0x03, 0xA3, 0x03],
            Self::RegisterEnvelopeKey => [0x11, 0x04, 0xA4, 0x04],
            Self::RegisterDeployment => [0x11, 0x05, 0xA5, 0x05],
            Self::ReadDeploymentView => [0x11, 0x06, 0xA6, 0x06],
            Self::VerifyAndSettleDelivery => [0x11, 0x07, 0xA7, 0x07],
            Self::EvaluateAuthorizationBatch => [0x11, 0x08, 0xA8, 0x08],
            Self::ReadEntitlementState => [0x11, 0x09, 0xA9, 0x09],
            Self::CreateOrWithdrawLock => [0x11, 0x0A, 0xAA, 0x0A],
            Self::RegisterEscrowDeployment => [0x11, 0x0B, 0xAB, 0x0B],
            Self::RedeemClaimVoucher => [0x11, 0x0C, 0xAC, 0x0C],
            Self::ReadVerifierKeyState => [0x11, 0x0D, 0xAD, 0x0D],
            Self::VerifyP256Attestation => [0x11, 0x0E, 0xAE, 0x0E],
            Self::ResolveAdapterBinding => [0x11, 0x0F, 0xAF, 0x0F],
            Self::ReadParameterSetStatus => [0x11, 0x10, 0xB0, 0x10],
        }
    }

    /// Returns `true` for zero-gas `view` / `pure` `eth_call` entrypoints.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        match self {
            Self::ReadDeploymentView
            | Self::EvaluateAuthorizationBatch
            | Self::ReadEntitlementState
            | Self::ReadVerifierKeyState
            | Self::VerifyP256Attestation
            | Self::ResolveAdapterBinding
            | Self::ReadParameterSetStatus => true,
            Self::BindIdentityAccount
            | Self::RotatePqKeyCommitment
            | Self::ExecuteSignedIntent
            | Self::RegisterEnvelopeKey
            | Self::RegisterDeployment
            | Self::VerifyAndSettleDelivery
            | Self::CreateOrWithdrawLock
            | Self::RegisterEscrowDeployment
            | Self::RedeemClaimVoucher => false,
        }
    }

    /// Admits boundary text into its owning [`BaseAbiFunctionKind`] variant.
    pub fn try_from_name(name: &str) -> BaseAbiFunctionKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, BaseAbiDomain::Function, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseAbiFunctionKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseAbiFunctionKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseAbiDomain::Function,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseAbiFunctionKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BaseAbiFunctionKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseAbiFunctionKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BaseAbiFunctionKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseStageOnePricingCode {
    /// Complete ordered slice of both Stage-1 `Base` pricing policy codes (`LC-03`, `S23`).
    pub const ALL: [Self; 2] = [Self::PlaintextZeroPrice, Self::DogfoodFlowProof];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PlaintextZeroPrice => "public_plaintext_zero_price",
            Self::DogfoodFlowProof => "public_dogfood_flow_proof",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PlaintextZeroPrice => 1,
            Self::DogfoodFlowProof => 2,
        }
    }

    /// Admits boundary text into its owning [`BaseStageOnePricingCode`] variant.
    pub fn try_from_name(name: &str) -> BaseStageOnePricingCodeAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, BaseAbiDomain::PricingPolicy, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseStageOnePricingCode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseStageOnePricingCodeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseAbiDomain::PricingPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseStageOnePricingCode {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BaseStageOnePricingCodeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseStageOnePricingCode {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BaseStageOnePricingCodeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
