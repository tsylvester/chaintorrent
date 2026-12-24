//! Bounded iterative secret-free JSON scanner enforcing depth, node-count, secret-key, HTTP(S) authority `@` credential, and PEM private-key marker invariants in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use serde_json::Value;

use crate::admission::{SecretKeyPatternKind, SettingsAdmissionKeyClassification};

use super::interface::{
    MAX_SETTINGS_DOCUMENT_JSON_DEPTH, MAX_SETTINGS_DOCUMENT_SCAN_NODES,
    SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS,
};

pub(super) enum SecretScanError {
    SecretDetected {
        material_kind: Option<SecretMaterialKind>,
        custody_class: Option<SecretCustodyClass>,
    },
    BudgetExceeded,
}

fn check_object_key_for_secret(key: &str) -> Result<(), SecretScanError> {
    match SettingsAdmissionKeyClassification::classify(key) {
        SettingsAdmissionKeyClassification::SecretKeyPattern {
            material_kind,
            custody_class,
            ..
        } => {
            return Err(SecretScanError::SecretDetected {
                material_kind,
                custody_class,
            });
        }
        SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. } => {
            let lower = key.to_ascii_lowercase();
            for material in SecretMaterialKind::ALL {
                if lower.contains(material.name()) {
                    return Err(SecretScanError::SecretDetected {
                        material_kind: Some(material),
                        custody_class: Some(material.custody_class()),
                    });
                }
            }
            for pattern in SecretKeyPatternKind::ALL {
                if lower.contains(pattern.name()) {
                    return Err(SecretScanError::SecretDetected {
                        material_kind: pattern.secret_material_kind(),
                        custody_class: pattern.custody_class(),
                    });
                }
            }
        }
        SettingsAdmissionKeyClassification::DeclaredSetting(_)
        | SettingsAdmissionKeyClassification::ProtocolFixedField(_)
        | SettingsAdmissionKeyClassification::ForbiddenSetting(_)
        | SettingsAdmissionKeyClassification::UnknownKey => {
            for material in SecretMaterialKind::ALL {
                if key == material.name() {
                    return Err(SecretScanError::SecretDetected {
                        material_kind: Some(material),
                        custody_class: Some(material.custody_class()),
                    });
                }
            }
        }
    }
    Ok(())
}

fn contains_http_authority_credentials(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for scheme in ["http://", "https://"] {
        let mut cursor = lower.as_str();
        while let Some(idx) = cursor.find(scheme) {
            let Some(after_scheme) = cursor.get(idx..).and_then(|rest| rest.strip_prefix(scheme))
            else {
                break;
            };
            let authority_end = after_scheme
                .find(|ch: char| ch == '/' || ch == '?' || ch == '#' || ch.is_ascii_whitespace())
                .unwrap_or(after_scheme.len());
            let authority = after_scheme.get(..authority_end).unwrap_or("");
            if authority.contains('@') {
                return true;
            }
            cursor = after_scheme;
        }
    }
    false
}

fn check_string_value_for_secret(text: &str) -> Result<(), SecretScanError> {
    if SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
    {
        return Err(SecretScanError::SecretDetected {
            material_kind: None,
            custody_class: None,
        });
    }
    if contains_http_authority_credentials(text) {
        return Err(SecretScanError::SecretDetected {
            material_kind: None,
            custody_class: None,
        });
    }
    Ok(())
}

pub(super) fn scan_json_value_for_secrets(root: &Value) -> Result<(), SecretScanError> {
    let mut stack: Vec<(&Value, usize)> = Vec::new();
    stack.push((root, 0_usize));
    let mut visited_nodes: usize = 0;

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_DOCUMENT_JSON_DEPTH {
            return Err(SecretScanError::BudgetExceeded);
        }
        visited_nodes = visited_nodes
            .checked_add(1)
            .ok_or(SecretScanError::BudgetExceeded)?;
        if visited_nodes > MAX_SETTINGS_DOCUMENT_SCAN_NODES {
            return Err(SecretScanError::BudgetExceeded);
        }

        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                check_string_value_for_secret(text)?;
            }
            Value::Array(items) => {
                let child_depth = depth
                    .checked_add(1)
                    .ok_or(SecretScanError::BudgetExceeded)?;
                for item in items.iter().rev() {
                    stack.push((item, child_depth));
                }
            }
            Value::Object(map) => {
                let child_depth = depth
                    .checked_add(1)
                    .ok_or(SecretScanError::BudgetExceeded)?;
                for (key, value) in map {
                    check_object_key_for_secret(key)?;
                    stack.push((value, child_depth));
                }
            }
        }
    }
    Ok(())
}
