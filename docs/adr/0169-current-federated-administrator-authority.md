# ADR 0169: Current federated administrator authority

## Status

Accepted and implemented for source 0.98.0 as `PQC-043C2B3C2B1`. Production external sessions/listeners are not built; this authority is locally exercised with the existing session contract and disposable PostgreSQL.

## Context

After the administration plane cuts over to an external provider, later provider management cannot keep managed-local as hidden authority. External-to-external migration therefore requires a current administrator session issued by the exact active provider. The transition itself revokes old-provider sessions, so exact retry must retrieve a committed receipt without authorizing a new mutation.

## Decision

`providermanagement.Authority` now distinguishes managed-local account authority from federated-session authority. Federated authority contains only server-constructed governed principal data, exact provider ID and a purpose-labelled session digest; no cookie or provider token crosses the domain contract.

PostgreSQL reloads and locks the session, requires ACTIVE state, exact tenant/provider/subject/administrator role/revocation version, current time bounds and an administration-plane binding to the same provider. The receipt projection stores only the safe truncated session object identifier. Substitution fails closed.

Enable/rollback checks an exact immutable transition receipt before current-authority revalidation. This exception can only return the byte-equivalent prior result; if no receipt exists or request content changes, the current session must validate. It permits recovery from a lost response after the transaction revoked its initiating session without enabling additional action.

## Consequences

A current external administrator can manage inactive candidates without managed-local fallback. `PQC-043C2B3C2B2` can now implement external-to-external cutover and retained exact rollback. Live provider session issuance, custody and listener qualification remain B4.
