# ADR 0239: Bounded Java factory configuration, not generated-key proof

Date: 2026-10-02
Status: accepted for PQC-052C7B; built/local, not ecosystem qualification

## Decision and source semantics

Extend C7A admission with a shared data-only configuration reader for both Java
parser modes. Only public selectors and canonical positive decimal size requests
survive; arbitrary strings, identifiers, provider values, key bodies and wrapper
source do not enter facts. The reader executes, imports and fetches nothing.

The JCA [KeyGenerator API](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/javax/crypto/KeyGenerator.html#init(int)) defines initialization with an algorithm-specific size in bits and permits unsupported-size rejection. Provider defaults vary. We record a source **request**, not successful generation, randomness quality, entropy or effective strength. [Mac factories](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/javax/crypto/Mac.html#getInstance(java.lang.String)) select a requested algorithm, not proof of a runtime MAC operation.

## Selected forms

- Exact C7A imported/qualified factory calls remain admission authority. Resolve
  reviewed final String/int locals and static-final fields defined before use
  in their enclosing scope. Typed declarations, name conflicts and writes close
  inference; ill-typed or shadowed values cannot substitute.
- Resolve only uniquely declared same-class **private static** zero/one-argument
  String/int wrappers with a single pure return expression. Literals, immutable
  constants, identity parameters and bounded nested wrappers are selected.
  Mutable values, overloads, cycles, side effects, arithmetic and casts remain
  unknown. Four resolution steps bound the chain.
- Public selectors are AES, DES, DESede, ChaCha20 and reviewed HmacMD5/HmacSHA1/
  HmacSHA256/HmacSHA384/HmacSHA512 names. Specific MAC selectors reuse the HMAC
  rule, preserving factory Use and UNKNOWN operation; derived facts carry a fixed
  bounded-configuration provenance marker. Key-generator selectors have explicit `...(key factory)` labels, never
  an encryption/MAC-execution claim.
- A uniquely typed same-method KeyGenerator local may expose one same-block,
  standalone, unconditional `init` request before generation. Reassignment,
  aliases/escape, shadows, conditional/nested or duplicate init, generation-first
  and unsupported calls/arguments close size inference. Only canonical decimal
  requests 1–65,536 are admitted: octal, hex, underscored, negative, suffixed and
  computed values stay unknown. Digest/OTP lengths cannot invent key size.
  Distinct same-rule same-line facts lose scalar configuration rather than mix
  values across uses; call multiplicity remains the existing coalesced contract.
  Known co-located obsolete selections still win classical assessment; a good
  factory cannot cancel their failure. Scalar size/digest remain unassigned.

## Projection and policy

The closed fact profile contains canonical factory marker plus optional
`configured-algorithm` and `configured-key-size-bits`. A strict shared reader
rejects duplicates, unknown fields, invalid values and compound facts. Existing
Algorithm/KeySizeBits fields carry source configuration only. Factory Use/RuleID,
UNKNOWN/LOW operation and no estimated strength survive metadata-only pruning.
HTML says **Requested key size (configuration only)**. Dashboard retains the
factory label/use and no strength; no general parameter-provenance graph is built.

Requests cannot pass the existing organization evaluator's minimum-actual-key or
known-operation requirements: those remain UNKNOWN. Known obsolete DES/TDEA/
HMAC-MD5 key-factory selections receive classical RED under the enforced profile;
SHA-1 MAC selection requires YELLOW review. Other configuration stays GRAY,
not approval. No factory creates PQC GREEN.

Java default detectors advance to **v4**, CryptoDB **1.9.0**, matrix **1.13.0**,
and classical profile **pqcscan-1.7.0**. Report/job/result/database schemas and
product version 0.100.0 are unchanged. No product cryptographic primitive, tenant
authority or external custody is added. Rescans may change a generic rule to HMAC;
history/suppressions are not rewritten or transferred silently. Deploy matching
rules/engine/receiver interpretation and new digest-pinned jobs; old jobs cannot
silently substitute new rules.

## Bounds, evidence and remaining work

Retain 2-MiB source, 1,024 call starts, 16-KiB factory calls and 256 delimiter depth;
add 65,536 tokens, 64 method declarations, 128 binding/constant names, 128-token
constant expressions and 16-KiB wrapper bodies. Syntax/token/budget failure lowers
file coverage. Configuration-specific budgets run only for eligible factory
files, not unrelated Java crypto source. Non-ASCII code identifiers and Unicode preprocessing are not
resolved; text blocks and other string bodies are opaque. Lambdas, method
references, inheritance and String-name/import uncertainty close additional
constant/wrapper inference while direct public literals remain usable.

This is not compilation, classpath/build selection, general control flow,
cross-file constructor/getter/provider resolution, arbitrary integer evaluation,
actual-key inspection or Java ecosystem qualification. The unchanged Java OTP
oracle still has six sites and all-GRAY incomplete coverage: explicit 512-bit
configuration is captured; computed size and cross-class algorithm getters stay
unknown. Source/license/oracle bytes are unchanged. Adversarial native/fallback,
policy, metadata-only/dashboard, JSON/HTML/browser, fuzz/resource and proportional
gate evidence is in VALIDATION.md.

Broader Java remains C7C. Next scanner-first corpus work is **PQC-052B2G4**, a
whole licensed C#/.NET candidate. Non-author review and approved representative
thresholds remain separate open gates, not inferred from passing checkpoints.
