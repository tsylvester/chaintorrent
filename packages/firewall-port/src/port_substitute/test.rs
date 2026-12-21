//! Unit test suite root for [`super`], partitioning closed-set identifiers, error formatting, setup and control, invocation intake/query/store/refusal/mutation paths, and the reusable port-contract runner.

#[path = "test_error_formatting.rs"]
mod test_error_formatting;
#[path = "test_harness.rs"]
mod test_harness;
#[path = "test_identifiers_and_errors.rs"]
mod test_identifiers_and_errors;
#[path = "test_invoke_commits.rs"]
mod test_invoke_commits;
#[path = "test_invoke_intake_and_query.rs"]
mod test_invoke_intake_and_query;
#[path = "test_invoke_mutations_and_faults.rs"]
mod test_invoke_mutations_and_faults;
#[path = "test_invoke_refusals.rs"]
mod test_invoke_refusals;
#[path = "test_invoke_store_and_reclaim.rs"]
mod test_invoke_store_and_reclaim;
#[path = "test_port_contract.rs"]
mod test_port_contract;
#[path = "test_setup_and_control.rs"]
mod test_setup_and_control;
#[path = "test_subject_factory.rs"]
mod test_subject_factory;
