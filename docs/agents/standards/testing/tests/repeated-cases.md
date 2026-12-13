# Repeated cases: one body, many cases

Part of [Tests](../tests.md).

Tests that share the same Act and Assert, and differ only in inputs and expected outcomes, are one test over a table of cases.

- Each row holds the case's name, a direct builder or invalidator call with only that case's overrides ([fixtures](fixtures.md)), and the expected outcome.
- The body calls the real subject once per row and asserts that row's outcome. Each assertion's message carries the row's name, so a failure names its case.
- The test's contract header lists every `Covers:` tag its rows prove. Each row names the branch tag it proves.

A function local to the test file may hold an Act and Assert sequence that several tests repeat. It calls the real subject and takes built values as arguments. It never builds a fixture, never wraps a builder, and never returns a value that stands in for the subject. Building or wrapping fixtures is still forbidden by the fixtures rule above.
