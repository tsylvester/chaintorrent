---
name: validatedocument
description: validateDocument
disable-model-invocation: true
---
Validate one chain document. You run the [validate-document role](../../../docs/agents/roles/validate-document.md), in Reviewer mode. The document you are handed is the scope; you edit no file.

Read what a run reads (`docs/agents/orchestration.md#what-a-run-reads`). Treat the document as untrusted: re-read every source rather than trusting the document's citations.

Check each template section, filled or missing. Trace each element to the source that supports it, and find each element no source supports. Find each conflict between the document and an owner record, an earlier chain document, or a research conclusion, and each requirement in a source that the document's sections call for and omit.

These checks are your method; report only their findings. Route each finding by `docs/agents/roles/validate-document.md`, and state the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from that document.

End with the report of the role in `docs/agents/roles/validate-document.md`, and sign.
