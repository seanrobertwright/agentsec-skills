# Lethal-trifecta assessment

**Trifecta active:** no

## Legs
- **private data**: — not detected
- **untrusted content**: — not detected
- **external comms**: — not detected

## Mitigations
- **rag sanitization**: ❌ not detected
- **prompt leak guard**: ❌ not detected
- **ssrf validation**: ❌ not detected
- **input size cap**: ❌ not detected
- **output guardrails**: ❌ not detected
- **per user scoping**: ❌ not detected

## Review questions for the agent (confirm manually / via the /security skill)
- Is every retrieved RAG chunk / tool result treated as untrusted data (neutralized + delimiter-wrapped)?
- Is retrieval scoped to the authenticated user only (no cross-tenant leakage)?
- Is model output sanitized before it reaches the client, and checked for system-prompt leakage?
- Is there an input size cap on all LLM-backed endpoints?
- Are agent-reachable URLs validated (no SSRF) or pinned to fixed endpoints?
- Does any tool let the model run code / shell / arbitrary SQL? If so, is it sandboxed / read-only?

