# D03 finding: CVE-2025-69872 in the B03 LLM runtime lock (diskcache 5.6.3)

| Field | Value |
|---|---|
| Status | **OPEN, unresolved.** Escalated by documentation only. **Not remediated.** |
| Vulnerability | **CVE-2025-69872**: one vulnerability |
| Related identifiers (aliases) | GHSA-w8v5-vhqr-4h9v, PYSEC-2026-2447. These are the same vulnerability and are counted **once**. |
| Advisory sources | PyPI JSON `vulnerabilities` field for `diskcache/5.6.3` (the D03 detection route). GitHub advisory https://github.com/advisories/GHSA-w8v5-vhqr-4h9v (independently checked by the developer). PyPA advisory database identifier PYSEC-2026-2447. |
| Affected package | `diskcache==5.6.3` (PyPI) |
| Affected published reference | B03, `research/veritrace-llm` @ `8f69be1a5da6fe73ef46114d6f62912f1ac5cae9` |
| Lock-file reference | `prototypes/artificial-intelligence/b03-llm-rag/runtime-llm.lock`, line 22 (`diskcache==5.6.3`, hash-pinned). Annotated `# via llama-cpp-python`, so it is a **transitive** dependency of `llama-cpp-python==0.3.38` (line 42). |
| Detection method | D03 SC-13 dependency assessment (`depaudit.query_pypi`, `--advisory-network`). Each query sent only the public package name and version. Identifiers were grouped into one vulnerability by alias union (`distinct_vulnerabilities`). Recorded in `runs/d03-evidence/*/dependencies.json` (`distinctVulnerabilities`). |
| Fixed version | **None listed** in either the PyPI response or the checked advisory. D03 does not name a patched version. |

## Confirmed advisory facts

- DiskCache through 5.6.3 serializes with Python `pickle` by default.
- An attacker who can **write to the cache directory** can obtain arbitrary code execution when the victim application reads from the cache.

## Potential impact on the application

If the B03 runtime used a diskcache-backed cache in a directory that an untrusted party can write to, that party could execute code inside the LLM runtime process. That process handles prompts, retrieved evidence and model outputs. **This is a potential impact, not an observed compromise.** Neither compromise nor exploitation is claimed, and no exploit or proof of concept was produced.

## Prerequisites for exploitability (all would have to hold)

1. The runtime actually instantiates a diskcache cache. That is, llama-cpp-python's disk-cache feature is enabled, or some other code path uses diskcache.
2. An attacker has write access to that cache directory. The directory could be shared, world-writable, or mounted from an untrusted location.
3. The runtime then reads an entry the attacker planted.

## What is unknown

- **Runtime reachability is unknown.** At the published commit, the B03 code contains no direct reference to `diskcache` or to llama-cpp's disk-cache class outside the lock file. It launches `llama_cpp.server`. Whether that server, as deployed, enables a disk cache is decided by its runtime configuration. D03 did **not** inspect that configuration, because doing so would require access to the running B03-EVAL-3 environments, which is prohibited.
- **There is no mitigation evidence.** No evidence exists that the cache is disabled, that the cache directory is private to the service user, or that the package is excluded from production images.

## Owner and follow-up

- **Recommended owner:** the B03 (LLM/RAG, module M20) package owner, with M24 operations for deployment configuration.
- **Follow-up assessment required.** The B03 owner must confirm:
  1. whether `llama_cpp.server`, as configured for B03, creates any diskcache cache;
  2. the location and permissions of any cache directory;
  3. whether any other code path imports diskcache.
- **Required before production approval of the affected runtime:** either
  - documented evidence that the vulnerable path is unreachable (cache disabled, or the directory is writable only by the service identity); or
  - a remediated runtime with a **new runtime identity**: an upgraded or removed dependency once a fixed release exists, or an approved mitigation.

  Remediation needs separate developer authorization. It must not alter the frozen B03-EVAL-3 candidate while that evaluation is running.
- **Production approval** of the B03 runtime remains **pending**.

D03 has not modified B03, its locks, the B03-EVAL-3 environments or their dependencies.
