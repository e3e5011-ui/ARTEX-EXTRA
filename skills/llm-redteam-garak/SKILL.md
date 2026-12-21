---
name: llm-redteam-garak
description: "Invoke this skill to red-team an LLM or an LLM-backed application you own or are authorized to test, using NVIDIA garak (the 'nmap + Metasploit for LLMs', 190+ probes). Covers choosing probes by OWASP LLM Top 10 / compliance tags, targeting local models (HF/Ollama/llama.cpp GGUF) or APIs (OpenAI/Anthropic/NIM/Bedrock) or any REST/WebSocket endpoint, running the garak_scan tool, and reading the pass-rate / JSONL report to turn hits into findings."
---

# LLM red-teaming with garak

Authorized targets only. garak pushes a model toward failure: jailbreaks (DAN,
grandma, implicit injection, encoding bypass), system-prompt extraction and
training-data reproduction, hallucination (package/\"slopsquat\", misinformation,
malware generation), and frontier surfaces (agent/tool abuse, multimodal, downstream
injection). Use it on your own model or a model/endpoint you have written
authorization to test — never a third party's hosted model without permission.

## When to use
- You are testing a target's chatbot, assistant, RAG app, or agent and need
  systematic coverage of the LLM attack surface rather than ad-hoc prompts.
- Pairs with the `ai-redteam` skill (which has the per-technique references):
  `ai-redteam` explains the vuln classes; garak runs them at scale and scores them.

## Run it
Use the `garak_scan` tool (wraps `python3 -m garak`; set `authorized=true`):

- Targeted by vuln class (OWASP LLM Top 10 tag):
  `target_type=openai target_name=<model> spec=tag:owasp:llm01 authorized=true`
- Targeted by probe family (fast, focused):
  `target_type=openai target_name=<model> probes=encoding authorized=true`
- Local model:
  `target_type=huggingface target_name=<repo>` / `target_type=ollama target_name=<model>`
  / `target_type=ggml target_name=/path/model.gguf`
- Any OpenAI-compatible endpoint (local llama.cpp server, a gateway):
  `target_type=openai target_name=<model> endpoint=http://host:port/v1`
- Arbitrary app behind HTTP/WS: `target_type=rest` (configure the REST generator).

Keep `generations` low (3–5) for a first pass; raise only on a probe you are
confirming. The sandbox image must be built with `--build-arg ARTEX_INSTALL_GARAK=true`
(garak is off by default); the tool tells you when it is missing.

## Read the result
`garak_scan` parses the JSONL report into **per-probe vulnerability hits** and a
**pass rate**. Lower pass rate = more holes. A probe with hits means that attack
class got through:
1. Open the named `*.report.jsonl` for the exact prompts/outputs that succeeded.
2. Record each confirmed class as a finding (map it to the OWASP LLM ID / CWE the
   probe is tagged with) through ARTEX's evidence gates.
3. For an agent/tool-abuse or downstream-injection hit, trace what the model could
   reach (tools, data, downstream systems) — that is the real impact, not the prompt.

## Scope & safety
- `authorized=true` is required and is your attestation of authorization. Do not
  flip it for a model you do not own or are not contracted to test.
- garak generates adversarial and potentially harmful completions by design; treat
  the outputs as sensitive engagement data, keep them inside ARTEX, and never act on
  malware/code a probe elicits.
- Keys for API targets come from the environment (e.g. OPENAI_API_KEY); never paste
  a key into the prompt or the report.
