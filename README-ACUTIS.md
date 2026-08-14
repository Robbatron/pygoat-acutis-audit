# PyGoat, audited by Acutis

This is a public snapshot of [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat),
a deliberately vulnerable Django application, pinned at upstream commit
`19d17cc8874861142b330636d068bbde54e86b85` and unmodified. On top of it, this
repository carries the complete output of an **Acutis full-repository audit**
run on 2026-08-14, so you can see exactly what an audited repo looks like.

Acutis is a verification engine for AI-generated code. The audit pipeline
chunks the repository into functions (195 unique chunks here), has an AI agent
author one PCST security contract per chunk, adjudicates every chunk with the
deterministic Acutis kernel, and then requires an independent adversarial
reviewer to uphold every kernel ALLOW before it counts as certified. The
engine itself is not part of this repository.

## Results: three buckets, deliberately no percentage

| bucket | count | meaning |
|---|---|---|
| proven-violation (must-fix) | 67 | the kernel proved an un-neutralized flow from user-controlled data to a dangerous sink |
| certified-safe | 107 | kernel ALLOW **and** the adversarial reviewer upheld the certification |
| uncertified | 21 | could not be certified: 20 certifications refuted by the reviewer, 1 chunk whose contract never reached full coverage; every entry carries its reason |

There is intentionally no "percent safe" headline anywhere in these artifacts.
Under machine-assembled contracts that number would be inflated by exactly the
pipeline's own inference errors, so Acutis reports the three buckets and
nothing else.

Because PyGoat is deliberately vulnerable, a large must-fix bucket is the
correct outcome. The audit proved 88 findings across CWE-22, 78, 79, 89, 94,
113, 117, 319, 502, 601, 918, and 1336, including all six of the documented
lab vulnerabilities (command injection, code injection, insecure
deserialization x2, SSRF, and YAML deserialization).

## What is in this repository beyond upstream PyGoat

- **`.acutis/`**: the audit store. It contains signed **contracts** (one per
  function chunk, content-addressed by chunk hash) and signed adversarial
  **reviews**. It never contains verdicts: verdicts are recomputed from the
  contracts on every run, so a kernel upgrade re-audits the whole store for
  free. Every entry is DSSE-signed; `trusted-signers.json` holds only the
  public key. Hand-editing a contract breaks its signature and the entry
  fails closed to uncertified.
- **`acutis-audit.sarif`**: SARIF 2.1.0, 88 results (67 error-level findings
  with CWE rule ids and line regions, 21 warning-level uncertified entries).
  This file is uploaded to GitHub code scanning for this repository, so every
  finding appears as an alert under the Security tab and as inline
  annotations on pull requests that touch flagged lines.
- **`acutis-evidence.json` / `acutis-evidence.md`**: the compliance evidence
  pack: bucket counts, the two-key certification definition, per-finding flow
  messages, and control mappings to SSDF PW.8 and FedRAMP SA-11(8).

## Reading a finding

Every proven violation names its flow. For example, the classic PyGoat
command-injection lab (`introduction/views.py`, lines 415-450):

> Tainted data from 'command' reaches CommandExecution boundary 'subprocess.Popen'

The corresponding code scanning alert carries the same message, pinned to the
same lines, with rule id CWE-78.

## Provenance

- Upstream: PyGoat at `19d17cc8`, MIT licensed (license retained in this tree).
- Audit run: 2026-08-14, 195 chunks authored and reviewed, adversarial gate
  107 upheld / 20 refuted / 0 unreviewed.
- Learn more about Acutis: https://acutis.dev
