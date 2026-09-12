# LDAP and Active Directory qualification plan

## Status and purpose

This is the qualification plan for `PQC-043C2`. The level-0 contract, bounded level-1 generic OpenLDAP wire profile and level-2 Samba AD-shaped binary identifier/group profile are locally qualified. ADR 0186 removes the linked NTLM/MD4 implementation and ADR 0189 records the exact Samba boundary. Windows Server, an approved AD channel-protection transport, production trust/custody, listener composition, production mapping and live qualification remain future work. This document is a runbook, not retained production evidence.

Execute it only within the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and retain approved results using the restricted [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md). This repository runbook is not evidence.

PQCScan is a network client. Development on macOS does not require the Mac to join a domain or run AD DS. The same provider-neutral client contract will be exercised against progressively more representative servers.

## Qualification ladder

| Level | Environment | Claim supported |
|---|---|---|
| 0 | Pure Go fake transport/contract tests | Parser, authority, bounds and error behavior built |
| 1 | Digest-pinned disposable OpenLDAP on an internal-only Docker bridge | Generic LDAP/LDAPS/StartTLS locally qualified for the bounded ADR 0182 profile |
| 2 | Pinned Samba AD-compatible environment in a Linux VM/container | Locally qualified for the exact ADR 0189 binary/account/`tokenGroups` profile; not Microsoft AD qualification |
| 3 | Windows Server AD DS VM on an isolated macOS host-only network | Microsoft AD DS locally qualified for the exact version/profile |
| 4 | Approved managed/customer directory | Production-representative evidence for the exact deployment profile; independent approval still required |

OpenLDAP and Samba results cannot be relabelled as Microsoft AD or production qualification. A Windows VM remains a controlled lab, not customer production.

## macOS local topology

```text
macOS development host
├── PQCScan Go test/client
├── Docker Desktop isolated bridge
│   └── disposable OpenLDAP
└── VMware Fusion/UTM/Parallels host-only network
    ├── optional Samba AD-compatible Linux VM
    ├── Windows Server AD DS DC1
    └── optional Windows Server AD DS DC2
```

The client connects by an exact test FQDN whose certificate chains to a generated or lab CA. Tests never use `InsecureSkipVerify`, plaintext simple bind, public network exposure or host environment credentials.

## Synthetic directory corpus

Every environment should contain equivalent synthetic identities:

- at least two organization administrators;
- security analyst, auditor, platform operator and asset-owner groups;
- direct and nested group membership;
- one cyclic/over-depth group fixture;
- renamed account retaining immutable SID/objectGUID/entryUUID;
- duplicate display name and duplicate email with different immutable IDs;
- disabled, locked, expired and password-change-required accounts;
- removed administrator membership;
- cross-organization group and subject substitution fixtures;
- authentication directory entries distinct from owner-directory records; and
- canary passwords/attributes that must not enter logs, audit, database or browser output.

## Generic LDAP gate

The disposable OpenLDAP profile currently proves:

- LDAPS and mandatory StartTLS with exact CA/name;
- plaintext and StartTLS downgrade denial;
- service search plus user bind without PQCScan password persistence or logging;
- empty-password denial before bind;
- escaped RFC 4514 DN and RFC 4515 filter handling;
- allowlisted base DN, scope and returned attributes;
- unique-result requirement, referral closure and result/page limits;
- timeout/cancellation and connection-loss closure;
- pre-bind admission contract without logging authentication input;
- generic unknown/wrong and duplicate responses; and
- immutable person/group `entryUUID` projection.

Still required before broader generic LDAP qualification: an enforced total BER response-byte/allocation ceiling, live certificate/trust rotation, a reviewed generic locked/disabled/password-expired schema, timing-enumeration assessment/equalization, production throttle integration, durable governance mapping, session revocation after removal, HA/load and audit correlation.

The image/package, configuration and test data must be pinned and reproducible. The test bridge has no public egress and is deleted after the run.

## AD-compatible gate

ADR 0189 executes this level with `make test-samba-directory`. It uses the exact digest and source revision recorded by the ADR, an internal-only Docker bridge, synthetic UPN/`sAMAccountName` identities and direct/nested security groups. The client receives only public CA material and transient service-bind bytes. The current simple bind intentionally reports no channel-binding evidence, so the gate cannot activate or authenticate through the AD profile.

The Samba profile additionally exercises:

- SID, objectGUID, UPN and `sAMAccountName` normalization;
- `memberOf`, direct and bounded nested groups;
- group rename without authority loss;
- group membership removal and current-session closure;
- AD-style disabled/locked/password-expired results; and
- exact schema/attribute substitution denial.

This gate is compatibility evidence only. Differences from Microsoft AD DS must remain listed rather than hidden by adapter fallbacks.

## Microsoft AD DS VM gate

The Windows Server profile uses a disposable evaluation/lab installation with snapshots and synthetic data only. It must qualify:

- documented AD DS installation and forest/domain provisioning;
- LDAPS certificate server-auth EKU, exact DC FQDN and trusted chain;
- LDAP signing policy and, where the selected bind mechanism supports it, channel binding;
- simple bind over TLS and separately reviewed SASL/GSSAPI profiles without implicit mixing;
- real SID/objectGUID, nested groups, account disablement/lockout/expiry and rename;
- DC certificate renewal and trust rollover;
- DC outage and optional two-controller failover without identity fallback;
- Windows event/audit correlation for accepted and denied binds; and
- complete VM/test identity cleanup or snapshot reset.

Kerberos/NTLM/Negotiate and LDAP SASL/GSSAPI are separate authentication profiles from simple LDAP bind over TLS. Supporting one cannot imply the others.

## Live provider qualification

An approved enterprise or managed-directory run additionally requires:

- exact provider/version/tenant and immutable configuration reference;
- least-privilege search identity and denied broader attributes/scopes;
- secret-custody rotation without credential disclosure;
- signing/channel-binding and network policy evidence where applicable;
- throttling, quota, lockout and recovery behavior;
- identity/group disablement and session revocation timing;
- HA/failover, backup/restore, upgrade and rollback;
- external directory/security audit correlation;
- latency/capacity measurements with large bounded groups; and
- independent security/operations approval.

No customer password, directory export, private key, raw LDAP trace or unrestricted event log may be retained in repository or ordinary CI artifacts.

## CI and execution ownership

- Ordinary pull-request CI: pure Go contract/adversarial tests plus the internal-only digest-pinned OpenLDAP gate.
- Every directory build: offline manifest/import/call audit plus Linux and Windows AMD64/ARM64 prohibited-symbol inspection through `make test-directory-dependency-profile`.
- Opt-in Linux VM/container gate: Samba compatibility.
- Self-hosted or manually controlled macOS VM gate: Windows Server AD DS.
- Restricted evidence system: approved live-provider qualification.

Future scripts must state prerequisites, exact versions/digests, synthetic fixtures, cleanup, expected denials, secret canaries and supported claim. A scaffold, skipped job or rendered configuration is not qualification.
