//! [`DerivationContextForm`] projections and validation and disjoint `128`-bit [`AesCtrCounterBlock128`] construction.

use hashing_port::declaration::HashingSecurityTier;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    AES_CTR_COUNTER_BLOCK_BYTES, AesCtrCounterBlock128, AesCtrCounterBlock128ConstructorParams,
    CounterBlock128Return, DerivationContextError, DerivationContextForm,
    DerivationContextFormValidateReturn, DerivationRole, DerivationScopeTier,
    SidecarEntryFormProjectionReturn,
};

impl DerivationContextForm {
    /// Projects the structural [`DerivationScopeTier`] of this closed form descriptor.
    #[must_use]
    pub const fn scope_tier(self) -> DerivationScopeTier {
        match self {
            Self::PublisherHierarchyRoot { .. } => DerivationScopeTier::PublisherHierarchyRoot,
            Self::AssetSetup { .. } => DerivationScopeTier::AssetSetup,
            Self::DeploymentGroupKey { .. } => DerivationScopeTier::DeploymentGroupKey,
            Self::ParameterSetGroup { .. } => DerivationScopeTier::ParameterSetGroup,
        }
    }

    /// Projects the [`DerivationRole`] governed by this closed form descriptor.
    #[must_use]
    pub const fn role(self) -> DerivationRole {
        match self {
            Self::PublisherHierarchyRoot { .. } => DerivationRole::PublisherRoot,
            Self::AssetSetup { role, .. } | Self::ParameterSetGroup { role, .. } => role,
            Self::DeploymentGroupKey { .. } => DerivationRole::PublisherPieceGroupKey,
        }
    }

    /// Projects the [`DeploymentAuthorityPosture`] governed by this closed form descriptor.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::PublisherHierarchyRoot { .. }
            | Self::AssetSetup { .. }
            | Self::DeploymentGroupKey { .. } => DeploymentAuthorityPosture::ExplicitPublisher,
            Self::ParameterSetGroup {
                authority_posture, ..
            } => authority_posture,
        }
    }

    /// Projects the [`CredentialForm`] governed by this closed form descriptor.
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::PublisherHierarchyRoot {
                credential_form, ..
            }
            | Self::AssetSetup {
                credential_form, ..
            }
            | Self::DeploymentGroupKey {
                credential_form, ..
            }
            | Self::ParameterSetGroup {
                credential_form, ..
            } => credential_form,
        }
    }

    /// Projects the [`AlgebraicCapabilityChoice`] of `self.credential_form()`.
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects the [`IdentityScope`] of `self.credential_form()`.
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Projects the [`SuiteKdfIdentifier`] governed by this closed form descriptor.
    #[must_use]
    pub const fn suite_kdf(self) -> SuiteKdfIdentifier {
        match self {
            Self::PublisherHierarchyRoot { suite_kdf, .. }
            | Self::AssetSetup { suite_kdf, .. }
            | Self::DeploymentGroupKey { suite_kdf, .. } => suite_kdf,
            Self::ParameterSetGroup { wrap_suite, .. } => match wrap_suite {
                SidecarWrapSuiteIdentifier::Kmac256OptionH1 => SuiteKdfIdentifier::Kmac256,
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical => SuiteKdfIdentifier::Blake3Keyed,
            },
        }
    }

    /// Projects the optional [`SidecarWrapSuiteIdentifier`] (`Some` solely on `ParameterSetGroup`).
    #[must_use]
    pub const fn wrap_suite(self) -> Option<SidecarWrapSuiteIdentifier> {
        match self {
            Self::ParameterSetGroup { wrap_suite, .. } => Some(wrap_suite),
            Self::PublisherHierarchyRoot { .. }
            | Self::AssetSetup { .. }
            | Self::DeploymentGroupKey { .. } => None,
        }
    }

    /// Projects the optional [`CounterLayout`] (`Some` on group-scoped tiers).
    #[must_use]
    pub const fn counter_layout(self) -> Option<CounterLayout> {
        match self {
            Self::DeploymentGroupKey { counter_layout, .. }
            | Self::ParameterSetGroup { counter_layout, .. } => Some(counter_layout),
            Self::PublisherHierarchyRoot { .. } | Self::AssetSetup { .. } => None,
        }
    }

    /// Projects the optional deployment [`CommitmentSchemeId`] (`Some` on group-scoped tiers).
    #[must_use]
    pub const fn deployment_commitment_scheme(self) -> Option<CommitmentSchemeId> {
        match self {
            Self::DeploymentGroupKey {
                deployment_commitment_scheme,
                ..
            }
            | Self::ParameterSetGroup {
                deployment_commitment_scheme,
                ..
            } => Some(deployment_commitment_scheme),
            Self::PublisherHierarchyRoot { .. } | Self::AssetSetup { .. } => None,
        }
    }

    /// Projects the optional Option C1 [`PlaintextRootDisclosureMode`] (`Some` on group-scoped tiers).
    #[must_use]
    pub const fn plaintext_disclosure_mode(self) -> Option<PlaintextRootDisclosureMode> {
        match self {
            Self::DeploymentGroupKey {
                plaintext_disclosure_mode,
                ..
            }
            | Self::ParameterSetGroup {
                plaintext_disclosure_mode,
                ..
            } => Some(plaintext_disclosure_mode),
            Self::PublisherHierarchyRoot { .. } | Self::AssetSetup { .. } => None,
        }
    }

    /// Projects the minimum Option H1 [`HashingSecurityTier`] floor required for transcript hashing and `XOF` derivation.
    #[must_use]
    pub const fn required_hashing_security_tier(self) -> HashingSecurityTier {
        if self.capability_choice().uses_lattice_algebra()
            || self.suite_kdf().is_option_h1_post_quantum_capable()
        {
            HashingSecurityTier::PostQuantumCategory5
        } else {
            HashingSecurityTier::Classical128
        }
    }

    /// Projects [`PieceGroupKeyFormDescriptor`] on group-scoped tiers (`None` on hierarchy/asset setup tiers).
    #[must_use]
    pub const fn piece_group_key_form(self) -> Option<PieceGroupKeyFormDescriptor> {
        match self.counter_layout() {
            Some(layout) => Some(PieceGroupKeyFormDescriptor::from_counter_layout(layout)),
            None => None,
        }
    }

    /// Projects [`WrappedPieceGroupKeyFormDescriptor`] on `ParameterSetGroup` (`None` on non-parameter-set tiers).
    #[must_use]
    pub const fn wrapped_piece_group_key_form(self) -> Option<WrappedPieceGroupKeyFormDescriptor> {
        match self {
            Self::ParameterSetGroup {
                wrap_suite,
                counter_layout,
                ..
            } => Some(WrappedPieceGroupKeyFormDescriptor::resolve(
                wrap_suite,
                counter_layout,
            )),
            Self::PublisherHierarchyRoot { .. }
            | Self::AssetSetup { .. }
            | Self::DeploymentGroupKey { .. } => None,
        }
    }

    /// Resolves [`SidecarEntryFormDescriptor`] on `ParameterSetGroup` (`Ok(None)` on non-parameter-set tiers).
    pub fn sidecar_entry_form(self) -> SidecarEntryFormProjectionReturn {
        match self {
            Self::PublisherHierarchyRoot { .. }
            | Self::AssetSetup { .. }
            | Self::DeploymentGroupKey { .. } => Ok(None),
            Self::ParameterSetGroup {
                credential_form,
                wrap_suite,
                ..
            } => SidecarEntryFormDescriptor::resolve(credential_form, wrap_suite)
                .map(Some)
                .map_err(DerivationContextError::CapsuleAndKeyForms),
        }
    }

    /// Validates role-to-tier alignment, First Finder escrow lineage/scope/disclosure rules, Option H1 capability bounds, and `DualKemCombine` form matching.
    pub fn validate(self) -> DerivationContextFormValidateReturn {
        let tier = self.scope_tier();
        let role = self.role();
        if role.scope_tier() != tier {
            return Err(DerivationContextError::InvalidRoleForScopeTier { role, tier });
        }

        let posture = self.authority_posture();
        if posture == DeploymentAuthorityPosture::FirstFinderEscrow {
            if role.requires_explicit_publisher_posture() {
                return Err(
                    DerivationContextError::PublisherLineageForbiddenUnderEscrow { role, posture },
                );
            }
            let actual_scope = self.identity_scope();
            if actual_scope != IdentityScope::Asset {
                return Err(
                    DerivationContextError::FirstFinderEscrowRequiresAssetScope { actual_scope },
                );
            }
            match self.plaintext_disclosure_mode() {
                Some(PlaintextRootDisclosureMode::Public) | None => {}
                Some(
                    actual_mode @ (PlaintextRootDisclosureMode::Keyed
                    | PlaintextRootDisclosureMode::Absent),
                ) => {
                    return Err(
                        DerivationContextError::FirstFinderEscrowRequiresPublicDisclosure {
                            actual_mode,
                        },
                    );
                }
            }
        }

        let capability_choice = self.capability_choice();
        match self.plaintext_disclosure_mode() {
            Some(
                disclosure_mode @ (PlaintextRootDisclosureMode::Keyed
                | PlaintextRootDisclosureMode::Absent),
            ) if !capability_choice.uses_lattice_algebra() => {
                return Err(
                    DerivationContextError::ConfidentialDisclosureRequiresLatticeCapability {
                        disclosure_mode,
                        capability_choice,
                    },
                );
            }
            Some(
                PlaintextRootDisclosureMode::Public
                | PlaintextRootDisclosureMode::Keyed
                | PlaintextRootDisclosureMode::Absent,
            )
            | None => {}
        }

        if let Some(wrap_suite) = self.wrap_suite() {
            let credential_form = self.credential_form();
            if !wrap_suite.admits_credential_form(credential_form) {
                return Err(
                    DerivationContextError::DisallowedWrapSuiteForCredentialForm {
                        wrap_suite,
                        credential_form,
                    },
                );
            }
        }

        let suite_kdf = self.suite_kdf();
        if !suite_kdf.admits_capability_choice(capability_choice) {
            return Err(DerivationContextError::DisallowedSuiteKdfForCapability {
                suite_kdf,
                capability_choice,
            });
        }

        if let Some(scheme_id @ CommitmentSchemeId::Blake3Bao1k) =
            self.deployment_commitment_scheme()
            && capability_choice.uses_lattice_algebra()
        {
            return Err(
                DerivationContextError::DisallowedCommitmentSchemeForCapability {
                    scheme_id,
                    capability_choice,
                },
            );
        }

        if role.requires_alternative_d_dual_form()
            && self.credential_form() != CredentialForm::AlternativeDDualEntitlement
        {
            return Err(
                DerivationContextError::DualKemRoleRequiresAlternativeDForm {
                    actual_form: self.credential_form(),
                },
            );
        }

        Ok(self)
    }
}

impl AesCtrCounterBlock128 {
    /// Constructs a disjoint `128`-bit `(IV || big_endian_counter)` block without whole-block integer addition or carry across the IV/counter boundary.
    pub fn try_new(params: AesCtrCounterBlock128ConstructorParams) -> CounterBlock128Return {
        let counter_layout = params.initialization_vector.counter_layout();
        let mut bytes = [0_u8; AES_CTR_COUNTER_BLOCK_BYTES];
        match counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => {
                bytes[..8].copy_from_slice(params.initialization_vector.as_bytes());
                bytes[8..16].copy_from_slice(&params.block_index.to_be_bytes());
            }
            CounterLayout::NinetySixIvThirtyTwo => {
                let counter_u32 = u32::try_from(params.block_index).map_err(|_| {
                    DerivationContextError::CounterBlockExceedsThirtyTwoBitLayout {
                        block_index: params.block_index,
                    }
                })?;
                bytes[..12].copy_from_slice(params.initialization_vector.as_bytes());
                bytes[12..16].copy_from_slice(&counter_u32.to_be_bytes());
            }
        }
        Ok(Self {
            counter_layout,
            block_index: params.block_index,
            bytes,
        })
    }

    /// Projects the governing [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Projects the validated zero-based `16`-byte AES-CTR block counter index.
    #[must_use]
    pub const fn block_index(&self) -> u64 {
        self.block_index
    }

    /// Borrows the canonical `16`-byte `(IV || big_endian_counter)` block without heap allocation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AES_CTR_COUNTER_BLOCK_BYTES] {
        &self.bytes
    }
}
