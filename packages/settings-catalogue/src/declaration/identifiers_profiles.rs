//! Closed-set `ALL` arrays, canonical spellings, wire codes, boundary admissions, and upstream projections for `SettingsSurfaceIdentifier` and `ChainNetworkProfileIdentifier` in [`super`].

use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::identifiers_core::{admit_by_name, admit_by_wire_code};
use super::interface_constants::SettingsDeclarationError;
use super::interface_identifiers::{
    ChainNetworkProfileIdentifier, ChainNetworkProfileIdentifierAdmissionReturn,
    SettingsDeclarationDomain, SettingsSurfaceIdentifier, SettingsSurfaceIdentifierAdmissionReturn,
};

impl SettingsSurfaceIdentifier {
    /// All `4` closed [`SettingsSurfaceIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [Self::Cli, Self::Desktop, Self::VscodeExtension, Self::Ipc];

    /// Returns the canonical lowercase snake-case spelling for this control surface.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Desktop => "desktop",
            Self::VscodeExtension => "vscode_extension",
            Self::Ipc => "ipc",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) for this control surface.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Cli => 1_u8,
            Self::Desktop => 2_u8,
            Self::VscodeExtension => 3_u8,
            Self::Ipc => 4_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsSurfaceIdentifier`].
    pub fn try_from_name(name: &str) -> SettingsSurfaceIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::Surface,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingsSurfaceIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsSurfaceIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::Surface,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingsSurfaceIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingsSurfaceIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsSurfaceIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingsSurfaceIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainNetworkProfileIdentifier {
    /// All `6` closed [`ChainNetworkProfileIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::BaseMainnet,
        Self::BaseSepolia,
        Self::LocalAnvil,
        Self::ChainPqMainnet,
        Self::ChainPqTestnet,
        Self::LocalChainPqDevnet,
    ];

    /// Returns the canonical lowercase snake-case spelling for this network profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaseMainnet => "base_mainnet",
            Self::BaseSepolia => "base_sepolia",
            Self::LocalAnvil => "local_anvil",
            Self::ChainPqMainnet => "chain_pq_mainnet",
            Self::ChainPqTestnet => "chain_pq_testnet",
            Self::LocalChainPqDevnet => "local_chain_pq_devnet",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=6_u8`) for this network profile.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BaseMainnet => 1_u8,
            Self::BaseSepolia => 2_u8,
            Self::LocalAnvil => 3_u8,
            Self::ChainPqMainnet => 4_u8,
            Self::ChainPqTestnet => 5_u8,
            Self::LocalChainPqDevnet => 6_u8,
        }
    }

    /// Admits canonical boundary text into [`ChainNetworkProfileIdentifier`].
    pub fn try_from_name(name: &str) -> ChainNetworkProfileIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::NetworkProfile,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ChainNetworkProfileIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainNetworkProfileIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::NetworkProfile,
            wire_code,
        )
    }

    /// Projects this network profile onto [`ChainIdentifier`] from [`chain_port::ledger_views`].
    #[must_use]
    pub const fn chain_identifier(self) -> ChainIdentifier {
        match self {
            Self::BaseMainnet | Self::BaseSepolia | Self::LocalAnvil => ChainIdentifier::Base,
            Self::ChainPqMainnet | Self::ChainPqTestnet | Self::LocalChainPqDevnet => {
                ChainIdentifier::ChainPq
            }
        }
    }

    /// Projects this network profile onto [`Caip2ChainNamespace`] from [`protocol_products::intent_and_voucher_forms`].
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        self.chain_identifier().caip2_namespace()
    }

    /// Projects this network profile onto [`SuiteChainFormsIdentifier`] from [`protocol_products::compatibility_suite`].
    #[must_use]
    pub const fn suite_chain_forms(self) -> SuiteChainFormsIdentifier {
        self.chain_identifier().suite_chain_forms()
    }

    /// Projects this network profile onto [`PrincipalIdFormDescriptor`] from [`protocol_products::deployment_identity`].
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.chain_identifier().principal_form()
    }

    /// Returns `true` when this network profile targets a local development network.
    #[must_use]
    pub const fn is_local_dev_profile(self) -> bool {
        match self {
            Self::LocalAnvil | Self::LocalChainPqDevnet => true,
            Self::BaseMainnet | Self::BaseSepolia | Self::ChainPqMainnet | Self::ChainPqTestnet => {
                false
            }
        }
    }
}

impl TryFrom<&str> for ChainNetworkProfileIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ChainNetworkProfileIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainNetworkProfileIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ChainNetworkProfileIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
