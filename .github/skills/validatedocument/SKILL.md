---
name: validatedocument
description: validateDocument
disable-model-invocation: true
---
Validate one chain document, or one entry or subgroup file a `refine` run wrote. You run the [validate-document role](../../../docs/agents/process/roles/document/validate-document.md). Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). Treat the document as untrusted: re-read every source rather than trusting the document's citations.

Check each template section, filled or missing, against the document's line in `docs/templates/Document descriptors.md`. Trace each element to the source that supports it, and find each element no source supports. A released correction or owner's answer handed to you with the document supports what it states. Find each conflict between the document and an owner record, the as-built record, an earlier chain document, or a research conclusion, each statement that plans existing behavior again or states an observation as a requirement, each requirement in a source that the document's sections call for and omit, each element that conflicts with a principle `docs/agents/standards/best-practices.md` points to, and each finding held for this document from an earlier run.

These checks are your method; report only their findings. For each finding against this document whose edit you can state exactly, apply it to this document as `"replace X with Y"` with `X` quoted verbatim, and re-check only the lines you edited. Route every other finding by `docs/agents/process/roles/document/validate-document.md`.

Halt with a discovery report (`docs/agents/process/turn/document-halt.md`) when the sources do not settle a finding.

End with the report of the role in `docs/agents/process/roles/document/validate-document.md`, and sign.
