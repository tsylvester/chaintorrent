//! Exhaustive `45`-family `family`/`selection` projections on [`StaticMemberDeclaration`] and validation/indexing on [`StaticMemberDeclarationSet`] for [`super`].

use std::collections::BTreeMap;

use crate::error::OrchestratorFamilyIdentifier;
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::{DeclarationGraphPrimitiveError, StaticMemberDeclarationMap};
use super::interface_static::{
    EmptyStaticMemberDeclarationSetParams, StaticMemberDeclaration, StaticMemberDeclarationSet,
    StaticMemberDeclarationSetConstructorParams, StaticMemberDeclarationSetReturn,
};

impl StaticMemberDeclaration {
    /// Returns the owning [`OrchestratorFamilyIdentifier`] for this static member declaration.
    #[must_use]
    pub const fn family(&self) -> OrchestratorFamilyIdentifier {
        match self {
            Self::ArtifactVerifier(_) => OrchestratorFamilyIdentifier::ArtifactVerifier,
            Self::AtRestCipher(_) => OrchestratorFamilyIdentifier::AtRestCipher,
            Self::Cas(_) => OrchestratorFamilyIdentifier::Cas,
            Self::ChainForms(_) => OrchestratorFamilyIdentifier::ChainForms,
            Self::Cipher(_) => OrchestratorFamilyIdentifier::Cipher,
            Self::ClaimStage(_) => OrchestratorFamilyIdentifier::ClaimStage,
            Self::ClaimVerifier(_) => OrchestratorFamilyIdentifier::ClaimVerifier,
            Self::Clock(_) => OrchestratorFamilyIdentifier::Clock,
            Self::ConsumptionStage(_) => OrchestratorFamilyIdentifier::ConsumptionStage,
            Self::CredentialStore(_) => OrchestratorFamilyIdentifier::CredentialStore,
            Self::Custody(_) => OrchestratorFamilyIdentifier::Custody,
            Self::DeliveryStage(_) => OrchestratorFamilyIdentifier::DeliveryStage,
            Self::Discovery(_) => OrchestratorFamilyIdentifier::Discovery,
            Self::Entropy(_) => OrchestratorFamilyIdentifier::Entropy,
            Self::Envelope(_) => OrchestratorFamilyIdentifier::Envelope,
            Self::Filesystem(_) => OrchestratorFamilyIdentifier::Filesystem,
            Self::Firewall(_) => OrchestratorFamilyIdentifier::Firewall,
            Self::FirstFinderStage(_) => OrchestratorFamilyIdentifier::FirstFinderStage,
            Self::Hashing(_) => OrchestratorFamilyIdentifier::Hashing,
            Self::IdempotencyStore(_) => OrchestratorFamilyIdentifier::IdempotencyStore,
            Self::Identity(_) => OrchestratorFamilyIdentifier::Identity,
            Self::IdentityStage(_) => OrchestratorFamilyIdentifier::IdentityStage,
            Self::Ingest(_) => OrchestratorFamilyIdentifier::Ingest,
            Self::InstallStage(_) => OrchestratorFamilyIdentifier::InstallStage,
            Self::Ipc(_) => OrchestratorFamilyIdentifier::Ipc,
            Self::Kdf(_) => OrchestratorFamilyIdentifier::Kdf,
            Self::Kem(_) => OrchestratorFamilyIdentifier::Kem,
            Self::Lifecycle(_) => OrchestratorFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation(_) => OrchestratorFamilyIdentifier::OperatorEscalation,
            Self::PackageHost(_) => OrchestratorFamilyIdentifier::PackageHost,
            Self::PairingStage(_) => OrchestratorFamilyIdentifier::PairingStage,
            Self::Payment(_) => OrchestratorFamilyIdentifier::Payment,
            Self::PlatformPaths(_) => OrchestratorFamilyIdentifier::PlatformPaths,
            Self::Proof(_) => OrchestratorFamilyIdentifier::Proof,
            Self::PublishStage(_) => OrchestratorFamilyIdentifier::PublishStage,
            Self::PublisherProof(_) => OrchestratorFamilyIdentifier::PublisherProof,
            Self::Redirect(_) => OrchestratorFamilyIdentifier::Redirect,
            Self::ResolutionStage(_) => OrchestratorFamilyIdentifier::ResolutionStage,
            Self::SeedHost(_) => OrchestratorFamilyIdentifier::SeedHost,
            Self::SidecarStage(_) => OrchestratorFamilyIdentifier::SidecarStage,
            Self::Signature(_) => OrchestratorFamilyIdentifier::Signature,
            Self::Storage(_) => OrchestratorFamilyIdentifier::Storage,
            Self::Submission(_) => OrchestratorFamilyIdentifier::Submission,
            Self::Transport(_) => OrchestratorFamilyIdentifier::Transport,
            Self::Wallet(_) => OrchestratorFamilyIdentifier::Wallet,
        }
    }

    /// Projects this static declaration's upstream member identifier into [`AdmittedMemberSelection`].
    #[must_use]
    pub fn selection(&self) -> AdmittedMemberSelection {
        match self {
            Self::ArtifactVerifier(d) => AdmittedMemberSelection::ArtifactVerifier(d.identifier()),
            Self::AtRestCipher(d) => AdmittedMemberSelection::AtRestCipher(d.member_identifier()),
            Self::Cas(d) => AdmittedMemberSelection::Cas(d.identifier()),
            Self::ChainForms(d) => AdmittedMemberSelection::ChainForms(d.identifier),
            Self::Cipher(d) => AdmittedMemberSelection::Cipher(d.identifier()),
            Self::ClaimStage(d) => AdmittedMemberSelection::ClaimStage(d.member_id()),
            Self::ClaimVerifier(d) => AdmittedMemberSelection::ClaimVerifier(d.member_id()),
            Self::Clock(d) => AdmittedMemberSelection::Clock(d.identifier()),
            Self::ConsumptionStage(d) => AdmittedMemberSelection::ConsumptionStage(d.identifier()),
            Self::CredentialStore(d) => AdmittedMemberSelection::CredentialStore(d.identifier()),
            Self::Custody(d) => AdmittedMemberSelection::Custody(d.identifier()),
            Self::DeliveryStage(d) => AdmittedMemberSelection::DeliveryStage(d.member_id()),
            Self::Discovery(d) => AdmittedMemberSelection::Discovery(d.identifier()),
            Self::Entropy(d) => AdmittedMemberSelection::Entropy(d.identifier()),
            Self::Envelope(d) => AdmittedMemberSelection::Envelope(d.identifier()),
            Self::Filesystem(d) => AdmittedMemberSelection::Filesystem(d.identifier()),
            Self::Firewall(d) => AdmittedMemberSelection::Firewall(d.identifier()),
            Self::FirstFinderStage(d) => AdmittedMemberSelection::FirstFinderStage(d.member()),
            Self::Hashing(d) => AdmittedMemberSelection::Hashing(d.identifier()),
            Self::IdempotencyStore(d) => AdmittedMemberSelection::IdempotencyStore(d.identifier()),
            Self::Identity(d) => AdmittedMemberSelection::Identity(d.identifier()),
            Self::IdentityStage(d) => AdmittedMemberSelection::IdentityStage(d.identifier()),
            Self::Ingest(d) => AdmittedMemberSelection::Ingest(d.identifier()),
            Self::InstallStage(d) => AdmittedMemberSelection::InstallStage(d.member_id()),
            Self::Ipc(d) => AdmittedMemberSelection::Ipc(d.member_id()),
            Self::Kdf(d) => AdmittedMemberSelection::Kdf(d.member()),
            Self::Kem(d) => AdmittedMemberSelection::Kem(d.identifier()),
            Self::Lifecycle(d) => AdmittedMemberSelection::Lifecycle(d.identifier()),
            Self::OperatorEscalation(d) => {
                AdmittedMemberSelection::OperatorEscalation(d.identifier())
            }
            Self::PackageHost(d) => AdmittedMemberSelection::PackageHost(d.identifier()),
            Self::PairingStage(d) => AdmittedMemberSelection::PairingStage(d.identifier()),
            Self::Payment(d) => AdmittedMemberSelection::Payment(d.member_id),
            Self::PlatformPaths(d) => AdmittedMemberSelection::PlatformPaths(d.member()),
            Self::Proof(d) => AdmittedMemberSelection::Proof(d.identifier()),
            Self::PublishStage(d) => AdmittedMemberSelection::PublishStage(d.member_id()),
            Self::PublisherProof(d) => AdmittedMemberSelection::PublisherProof(d.identifier()),
            Self::Redirect(d) => AdmittedMemberSelection::Redirect(d.identifier()),
            Self::ResolutionStage(d) => AdmittedMemberSelection::ResolutionStage(d.member_id()),
            Self::SeedHost(d) => AdmittedMemberSelection::SeedHost(d.member_id()),
            Self::SidecarStage(d) => AdmittedMemberSelection::SidecarStage(d.identifier()),
            Self::Signature(d) => AdmittedMemberSelection::Signature(d.member_identifier()),
            Self::Storage(d) => AdmittedMemberSelection::Storage(d.member_id()),
            Self::Submission(d) => AdmittedMemberSelection::Submission(d.identifier()),
            Self::Transport(d) => AdmittedMemberSelection::Transport(d.identifier()),
            Self::Wallet(d) => AdmittedMemberSelection::Wallet(d.member_id()),
        }
    }
}

fn validate_static_entry(
    decl: &StaticMemberDeclaration,
) -> Result<(), DeclarationGraphPrimitiveError> {
    match decl {
        StaticMemberDeclaration::ChainForms(cf) => {
            cf.validate()
                .map_err(DeclarationGraphPrimitiveError::ChainFormsDeclaration)?;
            Ok(())
        }
        StaticMemberDeclaration::Payment(pay) => {
            pay.validate()
                .map_err(DeclarationGraphPrimitiveError::PaymentDeclaration)?;
            Ok(())
        }
        StaticMemberDeclaration::ArtifactVerifier(_)
        | StaticMemberDeclaration::AtRestCipher(_)
        | StaticMemberDeclaration::Cas(_)
        | StaticMemberDeclaration::Cipher(_)
        | StaticMemberDeclaration::ClaimStage(_)
        | StaticMemberDeclaration::ClaimVerifier(_)
        | StaticMemberDeclaration::Clock(_)
        | StaticMemberDeclaration::ConsumptionStage(_)
        | StaticMemberDeclaration::CredentialStore(_)
        | StaticMemberDeclaration::Custody(_)
        | StaticMemberDeclaration::DeliveryStage(_)
        | StaticMemberDeclaration::Discovery(_)
        | StaticMemberDeclaration::Entropy(_)
        | StaticMemberDeclaration::Envelope(_)
        | StaticMemberDeclaration::Filesystem(_)
        | StaticMemberDeclaration::Firewall(_)
        | StaticMemberDeclaration::FirstFinderStage(_)
        | StaticMemberDeclaration::Hashing(_)
        | StaticMemberDeclaration::IdempotencyStore(_)
        | StaticMemberDeclaration::Identity(_)
        | StaticMemberDeclaration::IdentityStage(_)
        | StaticMemberDeclaration::Ingest(_)
        | StaticMemberDeclaration::InstallStage(_)
        | StaticMemberDeclaration::Ipc(_)
        | StaticMemberDeclaration::Kdf(_)
        | StaticMemberDeclaration::Kem(_)
        | StaticMemberDeclaration::Lifecycle(_)
        | StaticMemberDeclaration::OperatorEscalation(_)
        | StaticMemberDeclaration::PackageHost(_)
        | StaticMemberDeclaration::PairingStage(_)
        | StaticMemberDeclaration::PlatformPaths(_)
        | StaticMemberDeclaration::Proof(_)
        | StaticMemberDeclaration::PublishStage(_)
        | StaticMemberDeclaration::PublisherProof(_)
        | StaticMemberDeclaration::Redirect(_)
        | StaticMemberDeclaration::ResolutionStage(_)
        | StaticMemberDeclaration::SeedHost(_)
        | StaticMemberDeclaration::SidecarStage(_)
        | StaticMemberDeclaration::Signature(_)
        | StaticMemberDeclaration::Storage(_)
        | StaticMemberDeclaration::Submission(_)
        | StaticMemberDeclaration::Transport(_)
        | StaticMemberDeclaration::Wallet(_) => Ok(()),
    }
}

impl StaticMemberDeclarationSet {
    /// Validates `pub`-field static declarations (`ChainForms`, `Payment`) and deduplicates by `selection()`.
    pub fn try_new(
        params: StaticMemberDeclarationSetConstructorParams,
    ) -> StaticMemberDeclarationSetReturn {
        let mut declarations = BTreeMap::new();
        for decl in params.declarations {
            validate_static_entry(&decl)?;
            let selection = decl.selection();
            if declarations.contains_key(&selection) {
                return Err(DeclarationGraphPrimitiveError::DuplicateStaticDeclaration {
                    family: selection.family(),
                });
            }
            declarations.insert(selection, decl);
        }
        Ok(Self { declarations })
    }

    /// Infallibly constructs an empty [`StaticMemberDeclarationSet`] with zero runtime checks.
    #[must_use]
    pub const fn empty(_params: EmptyStaticMemberDeclarationSetParams) -> Self {
        Self {
            declarations: BTreeMap::new(),
        }
    }

    /// Borrows the validated static declaration map indexed by [`AdmittedMemberSelection`].
    #[must_use]
    pub fn declarations(&self) -> &StaticMemberDeclarationMap {
        &self.declarations
    }

    /// Looks up a validated [`StaticMemberDeclaration`] by its [`AdmittedMemberSelection`].
    #[must_use]
    pub fn get(&self, selection: AdmittedMemberSelection) -> Option<&StaticMemberDeclaration> {
        self.declarations.get(&selection)
    }
}
