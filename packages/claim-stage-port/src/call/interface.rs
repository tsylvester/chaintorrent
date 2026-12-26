//! Public family-call collaborators, call parameters, payload alias, and function-pointer signature for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use crate::acceptance::{AdmitClaimStageCompositionFn, ClaimStageAcceptancePlanParams};
use crate::declaration::{ClaimStageIdentifier, ClaimStageMemberDeclaration};
use crate::port::{ClaimStageCallFuture, ClaimStagePayload, IClaimStagePort};

/// Collaborator container for [`super::call_claim_stage`] holding dynamically dispatchable member ports keyed by closed [`ClaimStageIdentifier`] and the injected receipt-acceptance function (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// Zero production `Default`; manual `Debug` renders only [`ClaimStageIdentifier`] keys and `"<admit_claim_stage_composition>"` without concrete types or secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v3
/// // Contract: ClaimStageCallDeps formats secret-free and concrete-free Debug output showing only ClaimStageIdentifier keys and "<admit_claim_stage_composition>".
/// // Arrange: ClaimStageCallDeps with an empty members map and admit_claim_stage_composition.
/// // Act: clone deps and format Debug output.
/// // Assert: Debug output contains ClaimStageCallDeps, members, and "<admit_claim_stage_composition>", and cloned.members is empty.
/// use std::collections::BTreeMap;
/// use claim_stage_port::acceptance::admit_claim_stage_composition;
/// use claim_stage_port::call::ClaimStageCallDeps;
///
/// // Arrange
/// let deps = ClaimStageCallDeps {
///     members: BTreeMap::new(),
///     admit_composition: admit_claim_stage_composition,
/// };
///
/// // Act
/// let cloned = deps.clone();
/// let rendered = format!("{cloned:?}");
///
/// // Assert
/// assert!(rendered.contains("ClaimStageCallDeps"));
/// assert!(rendered.contains("members"));
/// assert!(rendered.contains("<admit_claim_stage_composition>"));
/// assert!(cloned.members.is_empty());
/// ```
#[derive(Clone)]
pub struct ClaimStageCallDeps {
    /// Dynamically dispatchable member port handles keyed by closed [`ClaimStageIdentifier`].
    pub members: BTreeMap<ClaimStageIdentifier, Arc<dyn IClaimStagePort>>,
    /// Injected pure receipt-acceptance function from [`crate::acceptance`].
    pub admit_composition: AdmitClaimStageCompositionFn,
}

impl Debug for ClaimStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_keys: Vec<ClaimStageIdentifier> = self.members.keys().copied().collect();
        f.debug_struct("ClaimStageCallDeps")
            .field("members", &member_keys)
            .field("admit_composition", &"<admit_claim_stage_composition>")
            .finish()
    }
}

/// Admitted member selection, member declaration, and acceptance plan parameters for [`super::call_claim_stage`] (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageCallParams {
    /// Selected closed claim-stage member identifier.
    pub identifier: ClaimStageIdentifier,
    /// Fold-admitted static member declaration for `(identifier, operation)`.
    pub member_declaration: ClaimStageMemberDeclaration,
    /// Fold-admitted acceptance plan parameters carrying plan parameters, release form, wired collaborators, finality ordering, and successor sidecar count.
    pub acceptance_plan_params: ClaimStageAcceptancePlanParams,
}

/// Move-only validated execution payload alias reusing [`ClaimStagePayload`] from [`crate::port`] without wrapping it.
pub type ClaimStageCallPayload = ClaimStagePayload;

/// Named 3-arity family-call function-pointer signature matching [`super::call_claim_stage`].
pub type ClaimStageCallFn = for<'a> fn(
    &'a ClaimStageCallDeps,
    ClaimStageCallParams,
    ClaimStageCallPayload,
) -> ClaimStageCallFuture<'a>;
