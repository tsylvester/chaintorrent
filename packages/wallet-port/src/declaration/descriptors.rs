//! Projections and resolution methods for [`WalletSessionFormDescriptor`], [`WalletSigningRequestFormDescriptor`], [`WalletOutputSlotInheritance`], and `test-support` `WalletDeclarationConformanceCheck`.

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    BASE_EIP712_SIGNING_REQUEST_HEADER_BYTES, CHAIN_PQ_SIGNING_REQUEST_HEADER_BYTES,
    MAX_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES, MAX_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES,
    WALLET_SESSION_BINDING_CHAIN_PQ_ENCODED_BYTES, WALLET_SESSION_BINDING_EVM_ENCODED_BYTES,
    WalletIdentifier, WalletInheritedProperty, WalletInputSlot, WalletOperationKind,
    WalletOutputSlot, WalletSessionFormDescriptor, WalletSessionFormResolveReturn,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_error::WalletDeclarationConformanceCheck;
use super::interface_error::WalletDeclarationError;
use super::interface_products::{WalletOutputInheritanceRule, WalletOutputSlotInheritance};

impl WalletSessionFormDescriptor {
    /// Returns the external wallet member owning `self`.
    #[must_use]
    pub const fn wallet_identifier(self) -> WalletIdentifier {
        match self {
            Self::Eip1193BaseEip712 => WalletIdentifier::Eip1193,
            Self::WalletConnectBaseEip712 | Self::WalletConnectChainPqSignIntent => {
                WalletIdentifier::WalletConnect
            }
        }
    }

    /// Returns the `CAIP-2` chain namespace bound to `self`.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::Eip1193BaseEip712 | Self::WalletConnectBaseEip712 => Caip2ChainNamespace::Eip155,
            Self::WalletConnectChainPqSignIntent => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Returns the external-wallet signing protocol bound to `self`.
    #[must_use]
    pub const fn signing_protocol(self) -> WalletSigningProtocol {
        WalletSigningProtocol::for_caip2_namespace(self.caip2_namespace())
    }

    /// Returns the principal width form descriptor bound to `self`.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.signing_protocol().principal_form()
    }

    /// Returns the compatible signing-request form descriptor for `self`.
    #[must_use]
    pub const fn compatible_signing_request_form(self) -> WalletSigningRequestFormDescriptor {
        WalletSigningRequestFormDescriptor::for_caip2_namespace(self.caip2_namespace())
    }

    /// Returns the exact fixed `V1`-prefixed canonical encoded byte length of `self`.
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::Eip1193BaseEip712 | Self::WalletConnectBaseEip712 => {
                WALLET_SESSION_BINDING_EVM_ENCODED_BYTES
            }
            Self::WalletConnectChainPqSignIntent => WALLET_SESSION_BINDING_CHAIN_PQ_ENCODED_BYTES,
        }
    }

    /// Resolves `(wallet_identifier, namespace)` to its closed session form descriptor, refusing `(Eip1193, ChainPq)` fail-closed (`BS32`).
    pub const fn resolve(
        wallet_identifier: WalletIdentifier,
        namespace: Caip2ChainNamespace,
    ) -> WalletSessionFormResolveReturn {
        match (wallet_identifier, namespace) {
            (WalletIdentifier::Eip1193, Caip2ChainNamespace::Eip155) => Ok(Self::Eip1193BaseEip712),
            (WalletIdentifier::Eip1193, Caip2ChainNamespace::ChainPq) => {
                Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                    wallet_identifier: WalletIdentifier::Eip1193,
                    namespace: Caip2ChainNamespace::ChainPq,
                })
            }
            (WalletIdentifier::WalletConnect, Caip2ChainNamespace::Eip155) => {
                Ok(Self::WalletConnectBaseEip712)
            }
            (WalletIdentifier::WalletConnect, Caip2ChainNamespace::ChainPq) => {
                Ok(Self::WalletConnectChainPqSignIntent)
            }
        }
    }
}

impl WalletSigningRequestFormDescriptor {
    /// Projects the signing-request form descriptor for `namespace`.
    #[must_use]
    pub const fn for_caip2_namespace(namespace: Caip2ChainNamespace) -> Self {
        match namespace {
            Caip2ChainNamespace::Eip155 => Self::BaseEip712,
            Caip2ChainNamespace::ChainPq => Self::ChainPqSignIntent,
        }
    }

    /// Returns the `CAIP-2` chain namespace bound to `self`.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::BaseEip712 => Caip2ChainNamespace::Eip155,
            Self::ChainPqSignIntent => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Returns the signing protocol bound to `self`.
    #[must_use]
    pub const fn signing_protocol(self) -> WalletSigningProtocol {
        WalletSigningProtocol::for_caip2_namespace(self.caip2_namespace())
    }

    /// Returns the principal width form descriptor bound to `self`.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.signing_protocol().principal_form()
    }

    /// Returns the emitted `SignedIntentFormDescriptor` bound to `self`.
    #[must_use]
    pub const fn emitted_signed_intent_form(self) -> SignedIntentFormDescriptor {
        self.signing_protocol().signed_intent_form()
    }

    /// Returns the exact fixed `V1`-prefixed header byte width of `self`.
    #[must_use]
    pub const fn header_byte_length(self) -> usize {
        match self {
            Self::BaseEip712 => BASE_EIP712_SIGNING_REQUEST_HEADER_BYTES,
            Self::ChainPqSignIntent => CHAIN_PQ_SIGNING_REQUEST_HEADER_BYTES,
        }
    }

    /// Returns the maximum canonical `V1`-prefixed encoded byte length of `self`.
    #[must_use]
    pub const fn max_encoded_byte_length(self) -> usize {
        match self {
            Self::BaseEip712 => MAX_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES,
            Self::ChainPqSignIntent => MAX_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES,
        }
    }

    /// Projects the `PublicUnscoped` `SignedIntent` single-use descriptor for `declared_byte_length`.
    #[must_use]
    pub const fn target_signed_intent_single_use_form(
        self,
        declared_byte_length: usize,
    ) -> SingleUseFormDescriptor {
        match self {
            Self::BaseEip712 | Self::ChainPqSignIntent => SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            },
        }
    }

    /// Returns `true` iff `wallet_identifier` supports `self` (`BS32`).
    #[must_use]
    pub const fn admits_wallet_identifier(self, wallet_identifier: WalletIdentifier) -> bool {
        wallet_identifier.admits_caip2_namespace(self.caip2_namespace())
    }

    /// Evaluates `BS32` signer-scheme authority for `(self, action_kind)`.
    #[must_use]
    pub const fn admits_signer_scheme(
        self,
        scheme_id: SignatureSchemeId,
        action_kind: IntentActionKind,
    ) -> bool {
        self.signing_protocol()
            .admits_signer_scheme(scheme_id, action_kind)
    }
}

impl WalletOutputSlotInheritance {
    /// Returns the canonical output-slot inheritance rule bundle for `wallet-port`.
    #[must_use]
    pub const fn canonical() -> Self {
        Self {
            verified_session_member: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::VerifiedSessionBinding,
                inherited_property: WalletInheritedProperty::WalletMember,
                source_input_slot: WalletInputSlot::SessionBinding,
            },
            verified_session_namespace: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::VerifiedSessionBinding,
                inherited_property: WalletInheritedProperty::Caip2Namespace,
                source_input_slot: WalletInputSlot::SessionBinding,
            },
            verified_session_principal_form: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::VerifiedSessionBinding,
                inherited_property: WalletInheritedProperty::PrincipalForm,
                source_input_slot: WalletInputSlot::SessionBinding,
            },
            verified_session_signing_protocol: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::VerifiedSessionBinding,
                inherited_property: WalletInheritedProperty::SigningProtocol,
                source_input_slot: WalletInputSlot::SessionBinding,
            },
            signed_intent_namespace: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::SignedIntent,
                inherited_property: WalletInheritedProperty::Caip2Namespace,
                source_input_slot: WalletInputSlot::SigningRequest,
            },
            signed_intent_principal_form: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::SignedIntent,
                inherited_property: WalletInheritedProperty::PrincipalForm,
                source_input_slot: WalletInputSlot::SigningRequest,
            },
            signed_intent_signing_protocol: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::SignedIntent,
                inherited_property: WalletInheritedProperty::SigningProtocol,
                source_input_slot: WalletInputSlot::SigningRequest,
            },
            signed_intent_emitted_form: WalletOutputInheritanceRule {
                output_slot: WalletOutputSlot::SignedIntent,
                inherited_property: WalletInheritedProperty::EmittedSignedIntentForm,
                source_input_slot: WalletInputSlot::SigningRequest,
            },
        }
    }

    /// Returns the ordered set of inheritance rules active for `operation`.
    #[must_use]
    pub fn rules_for_operation(
        operation: WalletOperationKind,
    ) -> BTreeSet<WalletOutputInheritanceRule> {
        let canonical = Self::canonical();
        let mut rules = BTreeSet::from([
            canonical.verified_session_member,
            canonical.verified_session_namespace,
            canonical.verified_session_principal_form,
            canonical.verified_session_signing_protocol,
        ]);
        match operation {
            WalletOperationKind::InspectActiveSession => {}
            WalletOperationKind::SignExplicitNonceIntent => {
                rules.insert(canonical.signed_intent_namespace);
                rules.insert(canonical.signed_intent_principal_form);
                rules.insert(canonical.signed_intent_signing_protocol);
                rules.insert(canonical.signed_intent_emitted_form);
            }
        }
        rules
    }
}

#[cfg(any(test, feature = "test-support"))]
impl WalletDeclarationConformanceCheck {
    /// All closed conformance checks in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::Caip10ValidRoundTrip,
        Self::Caip10MalformedRejected,
        Self::SessionBindingValidRoundTrip,
        Self::SessionBindingMalformedRejected,
        Self::SigningRequestValidRoundTrip,
        Self::SigningRequestSignedIntentPreservation,
        Self::SigningRequestMalformedRejected,
        Self::SigningOnlySecretIsolation,
        Self::Eip1193BaseOnlyNamespaceScoping,
    ];

    /// Returns the canonical snake-case diagnostic name for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Caip10ValidRoundTrip => "caip10_valid_round_trip",
            Self::Caip10MalformedRejected => "caip10_malformed_rejected",
            Self::SessionBindingValidRoundTrip => "session_binding_valid_round_trip",
            Self::SessionBindingMalformedRejected => "session_binding_malformed_rejected",
            Self::SigningRequestValidRoundTrip => "signing_request_valid_round_trip",
            Self::SigningRequestSignedIntentPreservation => {
                "signing_request_signed_intent_preservation"
            }
            Self::SigningRequestMalformedRejected => "signing_request_malformed_rejected",
            Self::SigningOnlySecretIsolation => "signing_only_secret_isolation",
            Self::Eip1193BaseOnlyNamespaceScoping => "eip1193_base_only_namespace_scoping",
        }
    }
}
