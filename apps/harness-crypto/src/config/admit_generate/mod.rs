#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use crate::generate::provides::{
    ADMIT_GENERATE_SELECTION_DEPS, AdmitGenerateSelectionParams, GENERATE_CONCRETES, MsmTermCount,
    MsmTermCountConstructorParams, VECTOR_KINDS, VectorCount, VectorCountConstructorParams,
    VectorKindConfiguration, VectorKindQuantities,
};
use interface::{
    AdmitGenerateDeps, AdmitGenerateErrorReturn, AdmitGenerateFn, AdmitGenerateParams,
    AdmitGeneratePayload, AdmitGenerateReturn, AdmitGenerateSuccessReturn, AdmittedGenerate,
};

pub fn admit_generate(
    deps: &AdmitGenerateDeps,
    _params: AdmitGenerateParams,
    payload: AdmitGeneratePayload,
) -> AdmitGenerateReturn {
    let _: AdmitGenerateFn = admit_generate;

    let member = match member_named(&payload.selection, GENERATE_CONCRETES, |member| {
        member.name()
    }) {
        Some(member) => member,
        None => {
            return Err(AdmitGenerateErrorReturn::Generate {
                text: payload.selection.clone(),
            });
        }
    };

    let member_table = match payload.generate.members.get(&payload.selection) {
        Some(table) => table.clone(),
        None => serde_json::json!({}),
    };
    let concrete = match (deps.admit_generate_selection)(
        &ADMIT_GENERATE_SELECTION_DEPS,
        AdmitGenerateSelectionParams {
            identifier: *member,
        },
        member_table,
    ) {
        Ok(success) => success.selection,
        Err(error) => return Err(AdmitGenerateErrorReturn::GenerateSelection(error)),
    };

    let mut kinds = Vec::with_capacity(payload.generate.kinds.len());
    for (key, entry) in &payload.generate.kinds {
        let kind = match member_named(key, VECTOR_KINDS, |member| member.name()) {
            Some(kind) => *kind,
            None => {
                return Err(AdmitGenerateErrorReturn::Kind { text: key.clone() });
            }
        };
        let count = match entry.count {
            Some(count) => match VectorCount::try_new(VectorCountConstructorParams { count }) {
                Ok(count) => Some(count),
                Err(error) => {
                    return Err(AdmitGenerateErrorReturn::Count { kind, error });
                }
            },
            None => None,
        };
        let terms = match entry.terms {
            Some(terms) => {
                match MsmTermCount::try_new(MsmTermCountConstructorParams { count: terms }) {
                    Ok(terms) => Some(terms),
                    Err(error) => {
                        return Err(AdmitGenerateErrorReturn::Terms { kind, error });
                    }
                }
            }
            None => None,
        };
        kinds.push(VectorKindConfiguration {
            kind,
            quantities: VectorKindQuantities {
                count,
                terms,
                message_length: entry.message_length,
            },
        });
    }

    Ok(AdmitGenerateSuccessReturn {
        admitted: AdmittedGenerate {
            concrete,
            identifier: *member,
            kinds,
        },
    })
}

fn member_named<'a, M>(
    text: &str,
    members: &'a [M],
    name_of: impl Fn(&M) -> &'static str,
) -> Option<&'a M> {
    members.iter().find(|member| name_of(member) == text)
}
