# Test derangements

Part of [Tests](../tests.md).

A green test is not evidence of a covered behavior. A test passes because the code is correct, or because the test was built such that it could never have failed. The two are indistinguishable by reading the result, so they are separated by **probe**, not by judgment: change something, and ask whether this test would have noticed.

Audit one test block at a time. A file-wide pass produces a summary, not an audit — the probes are per-block and must be run per-block.

Every derangement below is a defect in the **test**. Finding one is not a licence to edit the source.

## Incidental — the arrangement admits no counterfactual

The test asserts an outcome, but the fixture contains no subject the behavior would treat differently, so the assertion holds whether or not the behavior exists. A filtering test arranged with a single matching item passes with the filter deleted.

**Probe.** No-op the behavior under test — delete the filter, skip the transform, return the input unchanged. Does the test still pass? If yes, it is incidental.

**Remedy.** Populate the arrangement with the variation the behavior discriminates over — at least one subject that must be excluded, transformed differently, or rejected — and assert both sides: what survives and what does not. The `Arrange` line then names that variation, which is why it is a required field.

## Tautological — the expectation is derived from the arrangement

The test cannot fail because the answer was supplied to it. The input was constructed to be the expected output, or the expected value is computed by the same expression the implementation uses. A filtering test handed exactly the item that satisfies its assertion proves only that the item it was given is the item it was given.

**Probe.** Is any expected value produced by, derived from, or identical to the arrangement, rather than stated independently? If yes, it is tautological.

**Pass-through form.** The asserted value came from a builder default or a substitute's return and the subject merely relayed it. The test proves the fixture, not the transform.

**Remedy.** State expectations as independent literals, and arrange inputs that are not already the answer. Where the value must originate in a builder, assert what the subject *did to it*, never the value itself.

The separator in one line: **incidental fails to vary the input; tautological derives the expectation from it.** Both pass; neither can fail.

## Contract–assertion mismatch

The header claims a property or `Covers:` tag the body does not check, or the body checks a property the header does not claim. An unenforced comment drifts, and a drifted header is worse than no header — it tells the next auditor to stop looking.

**Probe.** Walk the `Covers` and `Assert` lines and the body's assertions in both directions. Every claim has an assertion; every assertion has a claim.

**Remedy.** Correct whichever is wrong. If the body is right, restate the header. If the header is right, the missing assertion is the defect.

## Layer misplacement — the property belongs to another scope

Each scope owns a kind of property: TypeScript shape and membership to the interface test, TypeScript guard validity to the guard test, public-surface usage to executable documentation examples, private folder and branch behavior to the unit test, product form and port declarations to contract tests, named pipeline plans to plan tests, and non-family TypeScript outer-boundary chains to integration tests.

**Probe.** Name the property the test asserts, then name the scope that owns it. If that is not this file's scope, the test is misplaced. A test naming a producer-consumer pair of plan stages or mocking both a producer and a downstream call is likewise misplaced (see [integrationTest](../scopes/integration.md)).

**Remedy.** Report the owning scope and where the property is already covered. Deleting a misplaced test that duplicates real coverage is correct; deleting one whose property is covered nowhere is a coverage loss — propose the move, not the deletion.

## Subject misplacement — the assertions exercise a collaborator

The behavior asserted belongs to a different function. The subject appears in the call but is incidental to the outcome: swap the subject for another implementation and the assertion still holds, because the value under assertion was produced by a dependency.

**Probe.** Which function must be correct for this assertion to hold? If it is not the subject, the test belongs to that function.

**Remedy.** Report the function the test actually covers, and propose it against that function's own folder.

## Audit evidence — the carve-out from Reviewer mode

[modes](../../../process/modes.md) requires each EO&D finding to be proven by a test that fails now and passes once the defect is fixed. A deranged test is an exception: the defect **is** the test, so there is no failing test to write. The evidence is the probe result stated concretely — "no-op the filter and this test still passes," "the expected id is the id the fixture was built with." A fabricated failing test is not evidence, and a finding with no probe result is not a finding.

The audit reports and halts; it does not edit ([discovery-halt](../../../process/turn/discovery-halt.md)).
