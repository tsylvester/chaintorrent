//! Stateful in-memory [`crate::port::IPackageHostPort`] substitute lifecycle, mutators, and secret-free `Debug` for [`super`].

use std::fmt::{self, Debug, Formatter};
use std::sync::{Arc, Mutex, PoisonError};

use crate::call::{
    PackageHostCallDeps, PackageHostRegisteredMember, SharedPackageHostPort,
    SinglePackageHostMemberDepsParams, ValidatedPackageHostRegisteredMemberParams,
};
use crate::declaration::{PackageHostMemberDeclaration, UpstreamRegistryAvailability};

use super::interface::{
    InMemoryPackageHostPortSubstitute, MAX_SUBSTITUTE_PACKAGES, MAX_SUBSTITUTE_SEEDED_ALIASES,
    MAX_SUBSTITUTE_SEEDED_TARBALLS, PackageHostSubstituteConstructorParams,
    PackageHostSubstituteError, PackageHostSubstituteOuterEdgeRefusal, PackageHostSubstituteReturn,
    PackageHostSubstituteSnapshot, PackageHostSubstituteState, PackageHostSubstituteUpdateReturn,
    UpsertSeededAliasCandidatesParams, UpsertSeededDistTagsParams, UpsertSeededTarballParams,
};
use super::substitute_errors::{
    validate_alias_candidate_entry, validate_dist_tags_entry, validate_outer_edge_refusal,
    validate_tarball_entry,
};

impl Debug for InMemoryPackageHostPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("InMemoryPackageHostPortSubstitute")
            .field("namespace", &guard.namespace.name())
            .field("authority_scope", &guard.authority_scope.name())
            .field("upstream_availability", &guard.upstream_availability.name())
            .field(
                "outer_edge_refusal_active",
                &guard.outer_edge_refusal.is_some(),
            )
            .field("seeded_tarball_count", &guard.seeded_tarballs.len())
            .field("seeded_package_count", &guard.seeded_dist_tags.len())
            .field("seeded_alias_count", &guard.seeded_alias_candidates.len())
            .field("invocation_count", &guard.invocation_count)
            .field("refused_count", &guard.refused_count)
            .finish()
    }
}

impl InMemoryPackageHostPortSubstitute {
    /// Validates every collection bound, namespace alignment, tarball/manifest invariant, `DeploymentId` receipt, signed statement, and outer-edge failure message before sealing substitute state (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
    pub fn try_new(params: PackageHostSubstituteConstructorParams) -> PackageHostSubstituteReturn {
        if params.seeded_tarballs.len() > MAX_SUBSTITUTE_SEEDED_TARBALLS {
            return Err(PackageHostSubstituteError::SeededTarballLimitExceeded {
                actual_count: params.seeded_tarballs.len(),
                max_count: MAX_SUBSTITUTE_SEEDED_TARBALLS,
            });
        }
        if params.seeded_dist_tags.len() > MAX_SUBSTITUTE_PACKAGES {
            return Err(PackageHostSubstituteError::SeededPackageLimitExceeded {
                actual_count: params.seeded_dist_tags.len(),
                max_count: MAX_SUBSTITUTE_PACKAGES,
            });
        }
        if params.seeded_alias_candidates.len() > MAX_SUBSTITUTE_SEEDED_ALIASES {
            return Err(PackageHostSubstituteError::SeededAliasLimitExceeded {
                actual_count: params.seeded_alias_candidates.len(),
                max_count: MAX_SUBSTITUTE_SEEDED_ALIASES,
            });
        }
        validate_outer_edge_refusal(params.outer_edge_refusal.as_ref())?;
        for (alias_key, record) in &params.seeded_tarballs {
            validate_tarball_entry(params.namespace, alias_key, record)?;
        }
        for (package_name, dist_tags) in &params.seeded_dist_tags {
            validate_dist_tags_entry(params.namespace, package_name, dist_tags)?;
        }
        for (alias_key, candidates) in &params.seeded_alias_candidates {
            validate_alias_candidate_entry(params.namespace, alias_key, candidates)?;
        }
        Ok(Self {
            state: Mutex::new(PackageHostSubstituteState {
                namespace: params.namespace,
                authority_scope: params.authority_scope,
                canonical_registry_host: params.canonical_registry_host,
                upstream_availability: params.upstream_availability,
                seeded_tarballs: params.seeded_tarballs,
                seeded_dist_tags: params.seeded_dist_tags,
                seeded_alias_candidates: params.seeded_alias_candidates,
                outer_edge_refusal: params.outer_edge_refusal,
                invocation_count: 0,
                served_loopback_count: 0,
                resolved_alias_count: 0,
                synthesized_packument_count: 0,
                refused_count: 0,
                observed_operations: Vec::new(),
            }),
        })
    }

    /// Wraps this substitute inside a shared dynamically dispatchable [`SharedPackageHostPort`] handle.
    #[must_use]
    pub fn into_shared_port(self) -> SharedPackageHostPort {
        Arc::new(self)
    }

    /// Registers this substitute inside a single-member [`PackageHostCallDeps`] paired with `declaration` (adding zero mock variant to `PackageHostIdentifier`).
    #[must_use]
    pub fn into_call_deps(self, declaration: PackageHostMemberDeclaration) -> PackageHostCallDeps {
        let member = PackageHostRegisteredMember::from_validated(
            ValidatedPackageHostRegisteredMemberParams {
                declaration,
                port: self.into_shared_port(),
            },
        );
        PackageHostCallDeps::from_single_member(SinglePackageHostMemberDepsParams { member })
    }

    /// Updates live simulated upstream registry availability (`Available` vs `Outage`).
    pub fn set_upstream_availability(&self, availability: UpstreamRegistryAvailability) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.upstream_availability = availability;
    }

    /// Validates and updates the active outer-edge refusal state without mutating state on blank member failure messages.
    pub fn set_outer_edge_refusal(
        &self,
        refusal: Option<PackageHostSubstituteOuterEdgeRefusal>,
    ) -> PackageHostSubstituteUpdateReturn {
        validate_outer_edge_refusal(refusal.as_ref())?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.outer_edge_refusal = refusal;
        Ok(())
    }

    /// Validates and inserts or replaces one seeded tarball record, enforcing `MAX_SUBSTITUTE_SEEDED_TARBALLS` on new keys.
    pub fn upsert_seeded_tarball(
        &self,
        params: UpsertSeededTarballParams,
    ) -> PackageHostSubstituteUpdateReturn {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        validate_tarball_entry(guard.namespace, &params.alias_key, &params.record)?;
        if !guard.seeded_tarballs.contains_key(&params.alias_key)
            && guard.seeded_tarballs.len() >= MAX_SUBSTITUTE_SEEDED_TARBALLS
        {
            return Err(PackageHostSubstituteError::SeededTarballLimitExceeded {
                actual_count: guard.seeded_tarballs.len().saturating_add(1),
                max_count: MAX_SUBSTITUTE_SEEDED_TARBALLS,
            });
        }
        guard
            .seeded_tarballs
            .insert(params.alias_key, params.record);
        Ok(())
    }

    /// Validates and inserts or replaces seeded ledger alias candidates for one alias key, enforcing `MAX_SUBSTITUTE_SEEDED_ALIASES` on new keys.
    pub fn upsert_seeded_alias_candidates(
        &self,
        params: UpsertSeededAliasCandidatesParams,
    ) -> PackageHostSubstituteUpdateReturn {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        validate_alias_candidate_entry(guard.namespace, &params.alias_key, &params.candidates)?;
        if !guard
            .seeded_alias_candidates
            .contains_key(&params.alias_key)
            && guard.seeded_alias_candidates.len() >= MAX_SUBSTITUTE_SEEDED_ALIASES
        {
            return Err(PackageHostSubstituteError::SeededAliasLimitExceeded {
                actual_count: guard.seeded_alias_candidates.len().saturating_add(1),
                max_count: MAX_SUBSTITUTE_SEEDED_ALIASES,
            });
        }
        guard
            .seeded_alias_candidates
            .insert(params.alias_key, params.candidates);
        Ok(())
    }

    /// Validates and inserts or replaces seeded `dist-tags` for one package, enforcing `MAX_SUBSTITUTE_PACKAGES` on new keys.
    pub fn upsert_seeded_dist_tags(
        &self,
        params: UpsertSeededDistTagsParams,
    ) -> PackageHostSubstituteUpdateReturn {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        validate_dist_tags_entry(guard.namespace, &params.package_name, &params.dist_tags)?;
        if !guard.seeded_dist_tags.contains_key(&params.package_name)
            && guard.seeded_dist_tags.len() >= MAX_SUBSTITUTE_PACKAGES
        {
            return Err(PackageHostSubstituteError::SeededPackageLimitExceeded {
                actual_count: guard.seeded_dist_tags.len().saturating_add(1),
                max_count: MAX_SUBSTITUTE_PACKAGES,
            });
        }
        guard
            .seeded_dist_tags
            .insert(params.package_name, params.dist_tags);
        Ok(())
    }

    /// Returns a cloned secret-free snapshot of live substitute state, exact saturating counters, and bounded chronological operation history.
    #[must_use]
    pub fn snapshot(&self) -> PackageHostSubstituteSnapshot {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        PackageHostSubstituteSnapshot {
            upstream_availability: guard.upstream_availability,
            outer_edge_refusal_active: guard.outer_edge_refusal.is_some(),
            invocation_count: guard.invocation_count,
            served_loopback_count: guard.served_loopback_count,
            resolved_alias_count: guard.resolved_alias_count,
            synthesized_packument_count: guard.synthesized_packument_count,
            refused_count: guard.refused_count,
            observed_operations: guard.observed_operations.clone(),
        }
    }
}
