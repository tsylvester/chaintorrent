//! Implementations for `ValidatedObjectSeedingEntry`, `ValidatedPerObjectSeedingPolicy`, `ValidatedNetworkContractBinding`, `ValidatedNetworkContractBindings`, and `ValidatedDevicePairingPolicy` in [`super`].

use std::collections::BTreeMap;

use chain_port::ledger_views::ChainIdentifier;
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingStageIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use seed_host_port::declaration::{ObjectSeedingDirective, SeedHostHoldingKind};

use crate::declaration::{
    ChainNetworkProfileIdentifier, SettingIdentifier, SettingValueDomainKind,
};
use crate::error::{SettingsCatalogueError, SettingsConstraintViolationKind};

use super::interface_identifiers::{
    MAX_PER_OBJECT_SEEDING_OVERRIDES, ValidatedDevicePairingPolicyReturn,
    ValidatedNetworkContractBindingReturn, ValidatedNetworkContractBindingsReturn,
    ValidatedObjectSeedingEntryReturn, ValidatedPerObjectSeedingPolicyReturn,
};
use super::interface_values_policies::{
    DecodedPrincipalBytes, DefaultPerObjectSeedingPolicyParams, SingleNetworkContractBindingParams,
    ValidatedDevicePairingPolicy, ValidatedDevicePairingPolicyConstructorParams,
    ValidatedDevicePairingPolicySpecParams, ValidatedNetworkContractBinding,
    ValidatedNetworkContractBindingConstructorParams, ValidatedNetworkContractBindings,
    ValidatedNetworkContractBindingsConstructorParams, ValidatedObjectSeedingEntry,
    ValidatedObjectSeedingEntryConstructorParams, ValidatedObjectSeedingEntrySpecParams,
    ValidatedObjectSeedingSpec, ValidatedPerObjectSeedingPolicy,
    ValidatedPerObjectSeedingPolicyConstructorParams,
};
use super::values_policies::constraint_error;

impl ValidatedObjectSeedingEntry {
    /// Admits a holding-compliant per-object seeding entry, refusing `(Obligated, DoNotSeed)` (`ST-03`).
    pub fn try_new(
        params: ValidatedObjectSeedingEntryConstructorParams,
    ) -> ValidatedObjectSeedingEntryReturn {
        if params.holding_kind == SeedHostHoldingKind::Obligated
            && params.directive == ObjectSeedingDirective::DoNotSeed
        {
            return Err(constraint_error(
                SettingIdentifier::PerObjectSeedingPolicy,
                SettingsConstraintViolationKind::ObligatedHoldingProtectionViolation,
                Some(SettingValueDomainKind::ObjectSeedingDirective),
                None,
            ));
        }
        Ok(Self {
            holding_kind: params.holding_kind,
            directive: params.directive,
        })
    }

    /// Infallibly constructs a validated seeding entry from [`ValidatedObjectSeedingSpec`].
    #[must_use]
    pub const fn from_validated(params: ValidatedObjectSeedingEntrySpecParams) -> Self {
        match params.spec {
            ValidatedObjectSeedingSpec::ObligatedSeed => Self {
                holding_kind: SeedHostHoldingKind::Obligated,
                directive: ObjectSeedingDirective::Seed,
            },
            ValidatedObjectSeedingSpec::Voluntary { directive } => Self {
                holding_kind: SeedHostHoldingKind::Voluntary,
                directive,
            },
        }
    }

    /// Returns the holding obligation kind.
    #[must_use]
    pub const fn holding_kind(self) -> SeedHostHoldingKind {
        self.holding_kind
    }

    /// Returns the admitted seeding directive.
    #[must_use]
    pub const fn directive(self) -> ObjectSeedingDirective {
        self.directive
    }
}

impl ValidatedPerObjectSeedingPolicy {
    /// Admits `0..=1_024` non-zero `bytes64`-root seeding overrides (`ST-03`, `XA-01`).
    pub fn try_new(
        params: ValidatedPerObjectSeedingPolicyConstructorParams,
    ) -> ValidatedPerObjectSeedingPolicyReturn {
        if params.overrides.len() > MAX_PER_OBJECT_SEEDING_OVERRIDES
            || params
                .overrides
                .contains_key(&[0_u8; BYTES64_IDENTIFIER_BYTES])
        {
            return Err(constraint_error(
                SettingIdentifier::PerObjectSeedingPolicy,
                SettingsConstraintViolationKind::OutOfBounds,
                Some(SettingValueDomainKind::ObjectSeedingDirective),
                None,
            ));
        }
        Ok(Self {
            default_directive: params.default_directive,
            overrides: params.overrides,
        })
    }

    /// Infallibly constructs a per-object seeding policy with an empty override map.
    #[must_use]
    pub const fn from_default_directive(params: DefaultPerObjectSeedingPolicyParams) -> Self {
        Self {
            default_directive: params.default_directive,
            overrides: BTreeMap::new(),
        }
    }

    /// Returns the default seeding directive.
    #[must_use]
    pub const fn default_directive(&self) -> ObjectSeedingDirective {
        self.default_directive
    }

    /// Borrows the validated per-root seeding override map.
    #[must_use]
    pub const fn overrides(
        &self,
    ) -> &BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], ValidatedObjectSeedingEntry> {
        &self.overrides
    }
}

fn decode_principal_bytes(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> Option<DecodedPrincipalBytes> {
    if principal.form_descriptor() != expected_form {
        return None;
    }
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .ok()?;
    match view {
        PrincipalIdView::EvmBytes20(inner) => Some(DecodedPrincipalBytes::EvmBytes20(inner.bytes)),
        PrincipalIdView::ProtocolBytes64(inner) => {
            Some(DecodedPrincipalBytes::ProtocolBytes64(inner.bytes))
        }
    }
}

impl ValidatedNetworkContractBinding {
    /// Admits a network contract binding enforcing principal-form alignment, contract distinctness, and `B_freeze` chain rules (`ST-03`).
    pub fn try_new(
        params: ValidatedNetworkContractBindingConstructorParams,
    ) -> ValidatedNetworkContractBindingReturn {
        let expected_form = params.network_profile.principal_form();
        let Some(registry_contract_bytes) =
            decode_principal_bytes(&params.registry_contract, expected_form)
        else {
            return Err(Self::incompatible_error());
        };
        let Some(entitlement_contract_bytes) =
            decode_principal_bytes(&params.entitlement_contract, expected_form)
        else {
            return Err(Self::incompatible_error());
        };
        if params.registry_contract == params.entitlement_contract {
            return Err(Self::incompatible_error());
        }
        match params.network_profile.chain_identifier() {
            ChainIdentifier::Base => {
                if params.b_freeze_snapshot_root.is_some() {
                    return Err(Self::incompatible_error());
                }
            }
            ChainIdentifier::ChainPq => {
                if params
                    .b_freeze_snapshot_root
                    .is_some_and(|root| root == [0_u8; BYTES64_IDENTIFIER_BYTES])
                {
                    return Err(Self::incompatible_error());
                }
            }
        }
        Ok(Self {
            network_profile: params.network_profile,
            registry_contract: params.registry_contract,
            entitlement_contract: params.entitlement_contract,
            registry_contract_bytes,
            entitlement_contract_bytes,
            b_freeze_snapshot_root: params.b_freeze_snapshot_root,
        })
    }

    pub(super) fn incompatible_error() -> SettingsCatalogueError {
        constraint_error(
            SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
            SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
            Some(SettingValueDomainKind::NetworkContractBindings),
            None,
        )
    }

    /// Returns the bound [`ChainNetworkProfileIdentifier`].
    #[must_use]
    pub const fn network_profile(&self) -> ChainNetworkProfileIdentifier {
        self.network_profile
    }

    /// Borrows the validated registry contract [`PrincipalId`].
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Borrows the validated entitlement contract [`PrincipalId`].
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }

    /// Borrows the optional validated `B_freeze` snapshot root (`None` on `Base`).
    #[must_use]
    pub const fn b_freeze_snapshot_root(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.b_freeze_snapshot_root.as_ref()
    }
}

impl ValidatedNetworkContractBindings {
    /// Admits a non-empty profile-keyed map of validated network contract bindings (`ST-03`).
    pub fn try_new(
        params: ValidatedNetworkContractBindingsConstructorParams,
    ) -> ValidatedNetworkContractBindingsReturn {
        if params.bindings.is_empty() {
            return Err(ValidatedNetworkContractBinding::incompatible_error());
        }
        for (profile, binding) in &params.bindings {
            if *profile != binding.network_profile() {
                return Err(ValidatedNetworkContractBinding::incompatible_error());
            }
        }
        Ok(Self {
            bindings: params.bindings,
        })
    }

    /// Infallibly wraps a single validated network contract binding.
    #[must_use]
    pub fn from_single(params: SingleNetworkContractBindingParams) -> Self {
        let mut bindings = BTreeMap::new();
        bindings.insert(params.binding.network_profile(), params.binding);
        Self { bindings }
    }

    /// Borrows the validated bindings map.
    #[must_use]
    pub const fn bindings(
        &self,
    ) -> &BTreeMap<ChainNetworkProfileIdentifier, ValidatedNetworkContractBinding> {
        &self.bindings
    }

    /// Looks up the validated binding for `profile`, if configured.
    #[must_use]
    pub fn get(
        &self,
        profile: ChainNetworkProfileIdentifier,
    ) -> Option<&ValidatedNetworkContractBinding> {
        self.bindings.get(&profile)
    }
}

impl ValidatedDevicePairingPolicy {
    /// Admits a `Q17g` device-pairing policy enforcing `sas_confirmation_form.admits_commit_reveal_form(commit_reveal_form)` (`ST-03`, `XA-02`).
    pub fn try_new(
        params: ValidatedDevicePairingPolicyConstructorParams,
    ) -> ValidatedDevicePairingPolicyReturn {
        if !params
            .sas_confirmation_form
            .admits_commit_reveal_form(params.commit_reveal_form)
        {
            return Err(constraint_error(
                SettingIdentifier::IdentityDevicePairingAction,
                SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                Some(SettingValueDomainKind::DevicePairingPolicy),
                None,
            ));
        }
        Ok(Self {
            pairing_stage: params.pairing_stage,
            kem_suite: params.kem_suite,
            commit_reveal_form: params.commit_reveal_form,
            sas_confirmation_form: params.sas_confirmation_form,
        })
    }

    /// Infallibly constructs a `Q17g` device-pairing policy from [`super::ValidatedPairingAntiGrindingPair`].
    #[must_use]
    pub const fn from_validated(params: ValidatedDevicePairingPolicySpecParams) -> Self {
        Self {
            pairing_stage: params.pairing_stage,
            kem_suite: params.kem_suite,
            commit_reveal_form: params.anti_grinding_pair.commit_reveal_form(),
            sas_confirmation_form: params.anti_grinding_pair.sas_confirmation_form(),
        }
    }

    /// Returns the pairing stage member identifier.
    #[must_use]
    pub const fn pairing_stage(self) -> PairingStageIdentifier {
        self.pairing_stage
    }

    /// Returns the pairwise KEM cipher suite (`0x0042` or `0x0051`).
    #[must_use]
    pub const fn kem_suite(self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Returns the reader-bootstrap anti-grinding commitment form.
    #[must_use]
    pub const fn commit_reveal_form(self) -> PairingCommitRevealFormDescriptor {
        self.commit_reveal_form
    }

    /// Returns the daemon-owned interactive presence and SAS confirmation form.
    #[must_use]
    pub const fn sas_confirmation_form(self) -> PairingSasConfirmationFormDescriptor {
        self.sas_confirmation_form
    }
}
