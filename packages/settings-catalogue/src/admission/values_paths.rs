//! Implementations for `ValidatedStoreRootPath` and `ValidatedStoreRootSet` plus shared failure-context helpers in [`super`].

use std::fmt::{Display, Formatter};

use platform_paths_port::declaration::{MAX_STORE_ROOT_PATH_BYTES, PathSyntaxKind, StoreRootKind};

use crate::declaration::{SettingIdentifier, SettingValueDomainKind};
use crate::error::{
    CoincidingStoreRootsPair, DistinctStoreRootPair, DistinctStoreRootPairParams,
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsLocalRefusalCause,
};

use super::interface_identifiers::{ValidatedStoreRootPathReturn, ValidatedStoreRootSetReturn};
use super::interface_values_paths::{
    UpdateStoreRootPathParams, ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams,
    ValidatedStoreRootSet, ValidatedStoreRootSetConstructorParams,
};

pub(super) fn setting_failure_context(
    setting: SettingIdentifier,
) -> Option<SettingsCatalogueFailureContext> {
    Some(SettingsCatalogueFailureContext::from_scope(
        ScopedSettingsCatalogueFailureContextParams {
            scope: SettingsCatalogueFailureScope::Setting(setting),
            surface: None,
            consent_operation: None,
            table_id: None,
            stage_idempotency_key: None,
            fencing_token: None,
        },
    ))
}

fn invalid_store_root_path_error(store_root: StoreRootKind) -> SettingsCatalogueError {
    let setting = SettingIdentifier::for_store_root_kind(store_root);
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
            expected_domain: Some(SettingValueDomainKind::StoreRootPath),
            bound_field: None,
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

fn has_control_or_edge_whitespace(raw: &str) -> bool {
    if raw.trim() != raw {
        return true;
    }
    raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F)
}

fn normalize_posix_absolute_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.contains('\\') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return None;
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return None;
    }
    Some(format!("/{}", segments.join("/")))
}

fn normalize_windows_absolute_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = char::from(bytes[0].to_ascii_lowercase());
        let rest = raw.get(3..)?;
        let mut segments: Vec<String> = Vec::new();
        for segment in rest.split(['\\', '/']) {
            if segment.is_empty() {
                continue;
            }
            if segment == "." || segment == ".." {
                return None;
            }
            segments.push(segment.to_ascii_lowercase());
        }
        if segments.is_empty() {
            return None;
        }
        return Some(format!("{drive}:/{}", segments.join("/")));
    }
    if let Some(unc_tail) = raw.strip_prefix("\\\\") {
        let mut parts: Vec<String> = Vec::new();
        for segment in unc_tail.split(['\\', '/']) {
            if segment.is_empty() {
                continue;
            }
            if segment == "." || segment == ".." {
                return None;
            }
            parts.push(segment.to_ascii_lowercase());
        }
        if parts.len() < 3 {
            return None;
        }
        return Some(format!("//{}", parts.join("/")));
    }
    None
}

impl ValidatedStoreRootPath {
    /// Validates and normalizes an absolute `ST-02` store-root directory path (`ST-02`, `ST-03`, `XA-01`).
    pub fn try_new(
        params: ValidatedStoreRootPathConstructorParams,
    ) -> ValidatedStoreRootPathReturn {
        let max_bytes = usize::from(MAX_STORE_ROOT_PATH_BYTES);
        if params.raw_path.is_empty() || params.raw_path.len() > max_bytes {
            return Err(invalid_store_root_path_error(params.store_root));
        }
        if has_control_or_edge_whitespace(&params.raw_path) {
            return Err(invalid_store_root_path_error(params.store_root));
        }
        let normalized_key = match params.path_syntax {
            PathSyntaxKind::PosixAbsolute => normalize_posix_absolute_path(&params.raw_path),
            PathSyntaxKind::WindowsAbsolute => normalize_windows_absolute_path(&params.raw_path),
        }
        .ok_or_else(|| invalid_store_root_path_error(params.store_root))?;

        Ok(Self {
            path_syntax: params.path_syntax,
            raw_path: params.raw_path,
            normalized_key,
        })
    }

    /// Returns the host [`PathSyntaxKind`] governing this validated store-root path.
    #[must_use]
    pub const fn path_syntax(&self) -> PathSyntaxKind {
        self.path_syntax
    }

    /// Borrows the original validated raw directory path string.
    #[must_use]
    pub fn raw_path(&self) -> &str {
        &self.raw_path
    }

    /// Borrows the canonical normalized comparison key used for coinciding-root refusal.
    #[must_use]
    pub fn normalized_key(&self) -> &str {
        &self.normalized_key
    }
}

impl Display for ValidatedStoreRootPath {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.raw_path)
    }
}

const fn distinct_pair_to_store_roots(
    pair: DistinctStoreRootPair,
) -> (StoreRootKind, StoreRootKind) {
    match pair {
        DistinctStoreRootPair::ConfigurationAndPlaintextCas => {
            (StoreRootKind::Config, StoreRootKind::PlaintextCas)
        }
        DistinctStoreRootPair::ConfigurationAndOwnedCiphertext => {
            (StoreRootKind::Config, StoreRootKind::CiphertextStore)
        }
        DistinctStoreRootPair::ConfigurationAndJobStore => {
            (StoreRootKind::Config, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::ConfigurationAndLogsAndMetrics => {
            (StoreRootKind::Config, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::ConfigurationAndTemporary => {
            (StoreRootKind::Config, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::PlaintextCasAndOwnedCiphertext => {
            (StoreRootKind::PlaintextCas, StoreRootKind::CiphertextStore)
        }
        DistinctStoreRootPair::PlaintextCasAndJobStore => {
            (StoreRootKind::PlaintextCas, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::PlaintextCasAndLogsAndMetrics => {
            (StoreRootKind::PlaintextCas, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::PlaintextCasAndTemporary => {
            (StoreRootKind::PlaintextCas, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::OwnedCiphertextAndJobStore => {
            (StoreRootKind::CiphertextStore, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::OwnedCiphertextAndLogsAndMetrics => (
            StoreRootKind::CiphertextStore,
            StoreRootKind::LogsAndMetrics,
        ),
        DistinctStoreRootPair::OwnedCiphertextAndTemporary => {
            (StoreRootKind::CiphertextStore, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::JobStoreAndLogsAndMetrics => {
            (StoreRootKind::JobStore, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::JobStoreAndTemporary => {
            (StoreRootKind::JobStore, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::LogsAndMetricsAndTemporary => {
            (StoreRootKind::LogsAndMetrics, StoreRootKind::Temporary)
        }
    }
}

impl ValidatedStoreRootSet {
    fn check_distinct_pairs(&self) -> Result<(), SettingsCatalogueError> {
        for distinct_pair in DistinctStoreRootPair::ALL {
            let (first_root, second_root) = distinct_pair_to_store_roots(distinct_pair);
            if self.get(first_root).normalized_key() == self.get(second_root).normalized_key() {
                let pair =
                    CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
                        pair: distinct_pair,
                    });
                return Err(SettingsCatalogueError::from_local_refusal(
                    LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::CoincidingStoreRoots { pair },
                        context: None,
                        unconsumed_single_use_input: None,
                    },
                ));
            }
        }
        Ok(())
    }

    /// Validates that all six `ST-02` store roots are present, syntax-aligned, and pairwise distinct (`ST-02`, `ST-03`).
    pub fn try_new(params: ValidatedStoreRootSetConstructorParams) -> ValidatedStoreRootSetReturn {
        for root in StoreRootKind::ALL {
            let Some(path) = params.roots.get(&root) else {
                return Err(invalid_store_root_path_error(root));
            };
            if path.path_syntax() != params.path_syntax {
                return Err(invalid_store_root_path_error(root));
            }
        }
        let mut roots = params.roots;
        let config = roots
            .remove(&StoreRootKind::Config)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::Config))?;
        let plaintext_cas = roots
            .remove(&StoreRootKind::PlaintextCas)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::PlaintextCas))?;
        let ciphertext_store = roots
            .remove(&StoreRootKind::CiphertextStore)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::CiphertextStore))?;
        let job_store = roots
            .remove(&StoreRootKind::JobStore)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::JobStore))?;
        let logs_and_metrics = roots
            .remove(&StoreRootKind::LogsAndMetrics)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::LogsAndMetrics))?;
        let temporary = roots
            .remove(&StoreRootKind::Temporary)
            .ok_or_else(|| invalid_store_root_path_error(StoreRootKind::Temporary))?;

        let set = Self {
            path_syntax: params.path_syntax,
            config,
            plaintext_cas,
            ciphertext_store,
            job_store,
            logs_and_metrics,
            temporary,
        };
        set.check_distinct_pairs()?;
        Ok(set)
    }

    /// Returns a new [`ValidatedStoreRootSet`] with one `ST-02` store root replaced after checking syntax alignment and all fifteen distinct pairs.
    pub fn with_updated_root(
        &self,
        params: UpdateStoreRootPathParams,
    ) -> ValidatedStoreRootSetReturn {
        if params.new_path.path_syntax() != self.path_syntax {
            return Err(invalid_store_root_path_error(params.root));
        }
        let mut next = self.clone();
        match params.root {
            StoreRootKind::Config => next.config = params.new_path,
            StoreRootKind::PlaintextCas => next.plaintext_cas = params.new_path,
            StoreRootKind::CiphertextStore => next.ciphertext_store = params.new_path,
            StoreRootKind::JobStore => next.job_store = params.new_path,
            StoreRootKind::LogsAndMetrics => next.logs_and_metrics = params.new_path,
            StoreRootKind::Temporary => next.temporary = params.new_path,
        }
        next.check_distinct_pairs()?;
        Ok(next)
    }

    /// Returns the shared host [`PathSyntaxKind`] across all six roots.
    #[must_use]
    pub const fn path_syntax(&self) -> PathSyntaxKind {
        self.path_syntax
    }

    /// Total panic-free lookup returning the validated path for any [`StoreRootKind`].
    #[must_use]
    pub const fn get(&self, root: StoreRootKind) -> &ValidatedStoreRootPath {
        match root {
            StoreRootKind::Config => &self.config,
            StoreRootKind::PlaintextCas => &self.plaintext_cas,
            StoreRootKind::CiphertextStore => &self.ciphertext_store,
            StoreRootKind::JobStore => &self.job_store,
            StoreRootKind::LogsAndMetrics => &self.logs_and_metrics,
            StoreRootKind::Temporary => &self.temporary,
        }
    }

    /// Returns `Some(&ValidatedStoreRootPath)` for the six `ST-02` path settings and `None` for all other settings.
    #[must_use]
    pub const fn path_for_setting(
        &self,
        setting: SettingIdentifier,
    ) -> Option<&ValidatedStoreRootPath> {
        match setting.store_root_kind() {
            Some(root) => Some(self.get(root)),
            None => None,
        }
    }
}
