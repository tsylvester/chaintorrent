//! Methods for [`FirstFinderStageCollaboratorSet`] and [`FirstFinderStageAcceptedOutputForms`] in [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    FirstFinderBootstrapOrigin, FirstFinderInnerFamilySelection, FirstFinderStageIdentifier,
    FirstFinderStageOutputForm,
};

use super::interface::{
    FirstFinderStageAcceptedOutputForms, FirstFinderStageCollaboratorSet,
    FirstFinderStageCollaboratorSetParams,
};

impl FirstFinderStageCollaboratorSet {
    /// Constructs a [`FirstFinderStageCollaboratorSet`] from caller-supplied inner family selections (`IC-05`).
    #[must_use]
    pub fn from_selections(params: FirstFinderStageCollaboratorSetParams) -> Self {
        Self {
            selections: params.selections,
        }
    }

    /// Constructs the canonical bootstrap collaborator set holding all `19` [`FirstFinderInnerFamilySelection::ALL`] selections (`IC-05`).
    #[must_use]
    pub fn canonical_bootstrap() -> Self {
        Self {
            selections: BTreeSet::from(FirstFinderInnerFamilySelection::ALL),
        }
    }

    /// Returns the wired inner family selections in canonical ascending `Ord` order.
    #[must_use]
    pub const fn selections(&self) -> &BTreeSet<FirstFinderInnerFamilySelection> {
        &self.selections
    }

    /// Returns whether `selection` is present in this collaborator set.
    #[must_use]
    pub fn contains(&self, selection: FirstFinderInnerFamilySelection) -> bool {
        self.selections.contains(&selection)
    }

    /// Returns the number of wired inner family selections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.selections.len()
    }

    /// Returns `true` when zero inner family selections are wired.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.selections.is_empty()
    }
}

impl FirstFinderStageAcceptedOutputForms {
    /// Returns the admitted stage member identifier.
    #[must_use]
    pub const fn member(&self) -> FirstFinderStageIdentifier {
        self.member
    }

    /// Returns the admitted bootstrap trigger origin.
    #[must_use]
    pub const fn origin(&self) -> FirstFinderBootstrapOrigin {
        self.origin
    }

    /// Returns the admitted compatibility statement form descriptor.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the admitted Option C1 Merkle commitment scheme identifier.
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the admitted `AES-256-CTR` counter layout.
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the admitted sidecar wrapping suite identifier.
    #[must_use]
    pub const fn wrap_suite(&self) -> SidecarWrapSuiteIdentifier {
        self.wrap_suite
    }

    /// Returns the admitted settlement chain-forms profile identifier.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the computed `ForegroundCasServed` output slot form.
    #[must_use]
    pub const fn foreground_cas_served(&self) -> FirstFinderStageOutputForm {
        self.foreground_cas_served
    }

    /// Returns the computed `BootstrapCompleted` output slot form.
    #[must_use]
    pub const fn bootstrap_completed(&self) -> FirstFinderStageOutputForm {
        self.bootstrap_completed
    }

    /// Returns the computed `BootstrapCheckpointRecorded` output slot form.
    #[must_use]
    pub const fn bootstrap_checkpoint_recorded(&self) -> FirstFinderStageOutputForm {
        self.bootstrap_checkpoint_recorded
    }

    /// Collects the three computed output slot forms into a deterministic three-element `BTreeSet` in canonical `Ord` order.
    #[must_use]
    pub fn output_forms(&self) -> BTreeSet<FirstFinderStageOutputForm> {
        BTreeSet::from([
            self.foreground_cas_served,
            self.bootstrap_completed,
            self.bootstrap_checkpoint_recorded,
        ])
    }
}
