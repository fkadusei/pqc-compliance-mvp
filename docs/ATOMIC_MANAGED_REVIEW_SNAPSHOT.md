# Atomic managed review snapshot: developer/reviewer guide

ADR 0286 stages C12B2B2B2B1, NOT a creation ceremony or action authority.
`CheckManagedAcceptedReview` has no product caller and returns only nil/error.

Frozen continuing non-author static review approves PR #258 code head
`72e33be7…` against `6e8e3628…`, with no required correction. ADR 0286 records
the restricted decision digest, six open activation conditions, source wording
annotations and exact suffix-comparison convention. No reviewer-executed test
or second human review; final-head CI and production remain separate.

## Data flow

Opaque session/CSRF + checked job/policy tuple → one restricted read-only
tenant snapshot and DB instant → current managed-local authority consistency →
the same job's accepted hybrid signature/receipt/policy integrity → rollback.

The private cores share the exact transaction, context and clock. Calling the
two standalone methods sequentially remains invalid as atomic composition.
The shared role/search-path/expiry profile also hardens the dormant standalone
accepted reader; normal result acceptance and receipt retry are unchanged.

## Local validation

Use the existing explicit loopback PostgreSQL sources, without printing values:

```sh
make postgres-migrate
make postgres-test
```

The composed lifecycle runs uncached. It exercises actual managed-local
authentication, policy-bound creation, lease/public keys, both hybrid signatures,
policy acceptance and exact receipt retry. A committed test receipt change
between private cores is invisible to the current view but denied by a new one.
Mutations are restored exactly; thirteen-table snapshots compare unchanged;
four concurrent read-only checks pass. Credentials/signing material and row
snapshots stay inside disposable test processes, never reports or GitHub.

## Do not overinterpret success

- It authenticates neither the original creator event nor a fresh one-use approval.
- It grants no scope, receipt, exception, execution or remediation.
- It does not survive a later commit or provide an authorized write barrier.
- Registered policy and caller compatibility are not operator policy activation.
- Historical key integrity is not current signing-key eligibility.
- Existing identity/metadata writers and creator credentials remain trusted.
- Timeout/body ceilings are not total heap/CPU/load or production qualification.

The next reviewed ceremony must establish immutable provenance and repeat
the necessary checks within the authorized write boundary. All report-1.7/
job-1.3 and suppression denials remain. Preserve standalone negative tests and
the no-product-caller/single-snapshot governance tripwires when extending it.
