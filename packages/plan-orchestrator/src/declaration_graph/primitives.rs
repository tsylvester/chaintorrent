//! Implementations of [`DeclarationOriginKind`], [`DeclarationGraphPrimitiveError`], and [`DeclaredInnerSelections`] for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::error::OrchestratorFamilyIdentifier;
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::{
    DeclarationGraphPrimitiveError, DeclarationOriginKind, DeclaredInnerSelections,
    DeclaredInnerSelectionsConstructorParams, DeclaredInnerSelectionsReturn,
    EmptyDeclaredInnerSelectionsParams, MAX_INNER_SELECTIONS_PER_MEMBER, MemberInnerSelectionMap,
    MemberInnerSelectionSet,
};

impl DeclarationOriginKind {
    /// All closed [`DeclarationOriginKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::StaticPackage, Self::PreFoldServiceRead];

    /// Returns the canonical lowercase snake-case spelling for this declaration origin kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StaticPackage => "static_package",
            Self::PreFoldServiceRead => "pre_fold_service_read",
        }
    }

    /// Classifies each of the `46` admitted upstream families as static-package or pre-fold service-read.
    #[must_use]
    pub const fn for_family(family: OrchestratorFamilyIdentifier) -> Self {
        match family {
            OrchestratorFamilyIdentifier::Chain => Self::PreFoldServiceRead,
            OrchestratorFamilyIdentifier::ArtifactVerifier
            | OrchestratorFamilyIdentifier::AtRestCipher
            | OrchestratorFamilyIdentifier::Cas
            | OrchestratorFamilyIdentifier::ChainForms
            | OrchestratorFamilyIdentifier::Cipher
            | OrchestratorFamilyIdentifier::ClaimStage
            | OrchestratorFamilyIdentifier::ClaimVerifier
            | OrchestratorFamilyIdentifier::Clock
            | OrchestratorFamilyIdentifier::ConsumptionStage
            | OrchestratorFamilyIdentifier::CredentialStore
            | OrchestratorFamilyIdentifier::Custody
            | OrchestratorFamilyIdentifier::DeliveryStage
            | OrchestratorFamilyIdentifier::Discovery
            | OrchestratorFamilyIdentifier::Entropy
            | OrchestratorFamilyIdentifier::Envelope
            | OrchestratorFamilyIdentifier::Filesystem
            | OrchestratorFamilyIdentifier::Firewall
            | OrchestratorFamilyIdentifier::FirstFinderStage
            | OrchestratorFamilyIdentifier::Hashing
            | OrchestratorFamilyIdentifier::IdempotencyStore
            | OrchestratorFamilyIdentifier::Identity
            | OrchestratorFamilyIdentifier::IdentityStage
            | OrchestratorFamilyIdentifier::Ingest
            | OrchestratorFamilyIdentifier::InstallStage
            | OrchestratorFamilyIdentifier::Ipc
            | OrchestratorFamilyIdentifier::Kdf
            | OrchestratorFamilyIdentifier::Kem
            | OrchestratorFamilyIdentifier::Lifecycle
            | OrchestratorFamilyIdentifier::OperatorEscalation
            | OrchestratorFamilyIdentifier::PackageHost
            | OrchestratorFamilyIdentifier::PairingStage
            | OrchestratorFamilyIdentifier::Payment
            | OrchestratorFamilyIdentifier::PlatformPaths
            | OrchestratorFamilyIdentifier::Proof
            | OrchestratorFamilyIdentifier::PublishStage
            | OrchestratorFamilyIdentifier::PublisherProof
            | OrchestratorFamilyIdentifier::Redirect
            | OrchestratorFamilyIdentifier::ResolutionStage
            | OrchestratorFamilyIdentifier::SeedHost
            | OrchestratorFamilyIdentifier::SidecarStage
            | OrchestratorFamilyIdentifier::Signature
            | OrchestratorFamilyIdentifier::Storage
            | OrchestratorFamilyIdentifier::Submission
            | OrchestratorFamilyIdentifier::Transport
            | OrchestratorFamilyIdentifier::Wallet => Self::StaticPackage,
        }
    }
}

impl Display for DeclarationGraphPrimitiveError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InnerSelectionsExceedMaximum {
                member_family,
                actual_count,
                max_count,
            } => write!(
                formatter,
                "declared inner selections for family '{}' ({actual_count}) exceed maximum ({max_count})",
                member_family.name()
            ),
            Self::DuplicateStaticDeclaration { family } => write!(
                formatter,
                "duplicate static member declaration supplied for family '{}'",
                family.name()
            ),
            Self::ChainFormsDeclaration(inner) => {
                write!(formatter, "invalid chain-forms static declaration: {inner}")
            }
            Self::PaymentDeclaration(inner) => {
                write!(formatter, "invalid payment static declaration: {inner}")
            }
        }
    }
}

impl Error for DeclarationGraphPrimitiveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ChainFormsDeclaration(inner) => Some(inner),
            Self::PaymentDeclaration(inner) => Some(inner),
            Self::InnerSelectionsExceedMaximum { .. } | Self::DuplicateStaticDeclaration { .. } => {
                None
            }
        }
    }
}

impl DeclaredInnerSelections {
    /// Validates per-member inner-selection fan-out (`<= MAX_INNER_SELECTIONS_PER_MEMBER`) and seals the table.
    pub fn try_new(
        params: DeclaredInnerSelectionsConstructorParams,
    ) -> DeclaredInnerSelectionsReturn {
        for (member, targets) in &params.edges {
            if targets.len() > MAX_INNER_SELECTIONS_PER_MEMBER {
                return Err(
                    DeclarationGraphPrimitiveError::InnerSelectionsExceedMaximum {
                        member_family: member.family(),
                        actual_count: targets.len(),
                        max_count: MAX_INNER_SELECTIONS_PER_MEMBER,
                    },
                );
            }
        }
        Ok(Self {
            edges: params.edges,
        })
    }

    /// Infallibly constructs an empty [`DeclaredInnerSelections`] table with zero runtime checks.
    #[must_use]
    pub const fn empty(_params: EmptyDeclaredInnerSelectionsParams) -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }

    /// Borrows the validated outer-to-inner member selection map.
    #[must_use]
    pub fn edges(&self) -> &MemberInnerSelectionMap {
        &self.edges
    }

    /// Borrows the declared inner member selections for `member`, if any.
    #[must_use]
    pub fn inner_selections_for(
        &self,
        member: AdmittedMemberSelection,
    ) -> Option<&MemberInnerSelectionSet> {
        self.edges.get(&member)
    }
}
