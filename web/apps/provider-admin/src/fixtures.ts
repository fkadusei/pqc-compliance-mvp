import { buildCreateCommand, validateCreateDraft, ProviderAPIError, type BindingState, type Candidate, type ChangePolicy, type Plane, type PolicyProposal, type PolicyProposalView, type ProviderRepository } from "./api";

const configuration: Candidate["configuration"] = {
  identity_profile: "oidc_v1", mfa_profile: "none", assurance_policy: "baseline",
  authority_url: "https://identity.example.test", relying_party_id: "pqcscan-preview", callback_url: "https://admin.example.test/auth/callback",
  group_claim: "groups", external_group_id: "example-platform-administrators", required_acr: "urn:example:baseline", required_amr: ["pwd"],
  maximum_authentication_age_seconds: 300, public_trust_reference: "trust:preview:v1",
};
export const previewCandidates: readonly Candidate[] = [
  { schema_version: "1.0.0", organization_id: "preview-organization", provider_id: "corporate-oidc", display_name: "Corporate identity", access_plane: "ADMINISTRATION", state: "TESTED", version: 2, configuration_digest: `sha3-384:${"0".repeat(96)}`, configuration, latest_test_id: "preview-test", created_at: "2026-09-01T10:00:00Z", updated_at: "2026-09-01T10:05:00Z" },
  { schema_version: "1.0.0", organization_id: "preview-organization", provider_id: "corporate-ldap", display_name: "Corporate LDAP", access_plane: "ADMINISTRATION", state: "DRAFT", version: 1, configuration_digest: `sha3-384:${"3".repeat(96)}`, configuration: {
    identity_profile: "ldap_v1", mfa_profile: "none", assurance_policy: "baseline",
    external_group_id: "550e8400-e29b-41d4-a716-446655440000", public_trust_reference: "trust:preview-ldap:v1",
    credential_reference: "custody:preview-ldap:v1", directory: { schema_version: "1.0.0", endpoint: "ldaps://ldap.example.test:636", transport_mode: "LDAPS",
      tls_profile: "directory-tls-server-auth-v1", server_name: "ldap.example.test", base_dn: "ou=people,dc=example,dc=test",
      login_attribute: "uid", user_object_class: "inetOrgPerson", stable_id_attribute: "entryUUID", stable_id_kind: "ENTRY_UUID",
      group_strategy: "LDAP_MEMBEROF_ENTRY_UUID_V1", maximum_groups: 64, operation_timeout_seconds: 5 } },
    created_at: "2026-09-01T09:30:00Z", updated_at: "2026-09-01T09:30:00Z" },
  { schema_version: "1.0.0", organization_id: "preview-organization", provider_id: "partner-saml", display_name: "Partner SAML broker", access_plane: "ADMINISTRATION", state: "DRAFT", version: 1, configuration_digest: `sha3-384:${"1".repeat(96)}`, configuration: { ...configuration, identity_profile: "saml_brokered_v1", external_group_id: "example-partner-admins" }, created_at: "2026-09-01T11:00:00Z", updated_at: "2026-09-01T11:00:00Z" },
  { schema_version: "1.0.0", organization_id: "preview-organization", provider_id: "workforce-oidc", display_name: "Workforce identity", access_plane: "USER", state: "ACTIVE", version: 3, configuration_digest: `sha3-384:${"2".repeat(96)}`, configuration: { ...configuration, external_group_id: "example-dashboard-users" }, latest_test_id: "preview-user-test", created_at: "2026-09-01T09:00:00Z", updated_at: "2026-09-01T09:10:00Z", activated_at: "2026-09-01T09:10:00Z" },
];
const previewBindings: Readonly<Record<Plane, BindingState>> = {
  ADMINISTRATION: { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION", observed_at: "2026-09-01T12:00:00Z", binding_version: 0,
    current: { source: "INSTALLED_MANAGED_LOCAL", provider_id: "local-managed", provider_version: 1, identity_profile: "local_managed_v1" } },
  USER: { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "USER", observed_at: "2026-09-01T12:00:00Z", binding_version: 7,
    current: { source: "EXTERNAL_CANDIDATE", provider_id: "workforce-oidc", provider_version: 3, identity_profile: "oidc_v1" },
    rollback: { provider_id: "local-managed", provider_version: 1, source: "INSTALLED_MANAGED_LOCAL", expires_at: "2026-09-01T12:15:00Z", eligible: true } },
};
// Synthetic presentation only: no accounts, sessions, grants or policies are created.
export function createPreviewRepository(): ProviderRepository {
  let candidates = structuredClone(previewCandidates);
  let policies: Record<Plane, ChangePolicy> = {
    ADMINISTRATION: { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION", version: 1,
      minimum_strength: "AAL1", maximum_authentication_age_seconds: 900, require_approval: false, policy_digest: `sha3-384:${"4".repeat(96)}` },
    USER: { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "USER", version: 1,
      minimum_strength: "AAL1", maximum_authentication_age_seconds: 900, require_approval: false, policy_digest: `sha3-384:${"5".repeat(96)}` },
  };
  let proposals: PolicyProposal[] = [];
  const approvals = new Set<string>(), applied = new Set<string>(), withdrawn = new Set<string>();
  return { mode: "fixture", async getSession() { return { authenticated: true, organization_id: "preview-organization", subject: "preview-person", roles: ["organization-admin"], strength: "AAL1", expires_at: new Date(Date.now() + 900_000).toISOString() }; },
    async list(plane) { return structuredClone(candidates.filter((candidate) => candidate.access_plane === plane)); }, async binding(plane) { return structuredClone(previewBindings[plane]); },
    async readPolicy(plane) { return structuredClone(policies[plane]); },
    async listPolicyProposals(plane) { const current = policies[plane]; return structuredClone(proposals.filter((proposal) => proposal.current_policy.access_plane === plane && proposal.current_policy.policy_digest === current.policy_digest && !applied.has(proposal.proposal_id) && !withdrawn.has(proposal.proposal_id) && Date.parse(proposal.expires_at) > Date.now())); },
    async listPolicyProposalHistory(plane) { const current = policies[plane]; return structuredClone(proposals.filter((proposal) => proposal.current_policy.access_plane === plane).map((proposal): PolicyProposalView => ({ proposal,
      status: applied.has(proposal.proposal_id) ? "APPLIED" : withdrawn.has(proposal.proposal_id) ? "WITHDRAWN" : Date.parse(proposal.expires_at) <= Date.now() ? "EXPIRED" :
        proposal.current_policy.policy_digest !== current.policy_digest ? "SUPERSEDED" :
          (current.require_approval || proposal.proposed_policy.require_approval && !current.require_approval) && !approvals.has(proposal.proposal_id) ? "AWAITING_APPROVAL" : "READY_TO_ACTIVATE" })).reverse()); },
    async proposePolicy(draft, current, actorSubject) {
      if (current.policy_digest !== policies[current.access_plane].policy_digest) throw new ProviderAPIError(409);
      const stronger = (draft.minimum_strength > current.minimum_strength) || draft.maximum_authentication_age_seconds < current.maximum_authentication_age_seconds || draft.require_approval && !current.require_approval;
      const weaker = (draft.minimum_strength < current.minimum_strength) || draft.maximum_authentication_age_seconds > current.maximum_authentication_age_seconds || !draft.require_approval && current.require_approval;
      if (!stronger && !weaker) throw new ProviderAPIError(409);
      const created = new Date(), proposalID = `preview-policy-${proposals.length + 1}`;
      const digestDigit = "0123456789abcdef"[(6 + proposals.length) % 16]!;
      const equivalent = proposals.find((proposal) => proposal.actor_subject === actorSubject && proposal.current_policy.policy_digest === current.policy_digest &&
        proposal.proposed_policy.minimum_strength === draft.minimum_strength && proposal.proposed_policy.maximum_authentication_age_seconds === draft.maximum_authentication_age_seconds &&
        proposal.proposed_policy.require_approval === draft.require_approval && !applied.has(proposal.proposal_id) && !withdrawn.has(proposal.proposal_id) && Date.parse(proposal.expires_at) > Date.now());
      if (equivalent !== undefined) return structuredClone({ ...equivalent, replayed: true });
      const proposal: PolicyProposal = { schema_version: "1.0.0", organization_id: current.organization_id, proposal_id: proposalID,
        actor_subject: actorSubject, current_policy: structuredClone(current), proposed_policy: { ...structuredClone(current), ...draft,
          version: current.version + 1, policy_digest: `sha3-384:${digestDigit.repeat(96)}` },
        command_digest: `sha3-384:${"a".repeat(96)}`, impact: stronger && weaker ? "MIXED" : stronger ? "TIGHTENING" : "RELAXING",
        created_at: created.toISOString(), expires_at: new Date(created.getTime() + 900_000).toISOString(), replayed: false };
      proposals.push(proposal); return structuredClone(proposal);
    },
    async approvePolicy(proposal, approverSubject) {
      if (proposal.actor_subject === approverSubject || (!policies[proposal.current_policy.access_plane].require_approval && !proposal.proposed_policy.require_approval)) throw new ProviderAPIError(409);
      approvals.add(proposal.proposal_id); const approved = new Date(); return { schema_version: "1.0.0", organization_id: proposal.organization_id,
        approval_id: `preview-approval-${proposal.proposal_id}`, proposal_id: proposal.proposal_id, access_plane: proposal.current_policy.access_plane,
        actor_subject: proposal.actor_subject, approver_subject: approverSubject, command_digest: proposal.command_digest,
        policy_digest: proposal.current_policy.policy_digest, approved_at: approved.toISOString(), expires_at: new Date(approved.getTime() + 300_000).toISOString(), replayed: false };
    },
    async applyPolicy(proposal, actorSubject) {
      const current = policies[proposal.current_policy.access_plane];
      const approvalRequired = current.require_approval || proposal.proposed_policy.require_approval && !current.require_approval;
      if (proposal.actor_subject !== actorSubject || current.policy_digest !== proposal.current_policy.policy_digest || withdrawn.has(proposal.proposal_id) || approvalRequired && !approvals.has(proposal.proposal_id)) throw new ProviderAPIError(approvalRequired ? 403 : 409);
      policies = { ...policies, [current.access_plane]: structuredClone(proposal.proposed_policy) };
      applied.add(proposal.proposal_id);
      return { schema_version: "1.0.0", request_id: `preview-apply-${proposal.proposal_id}`, proposal_id: proposal.proposal_id,
        previous_policy_digest: current.policy_digest, policy: structuredClone(proposal.proposed_policy), applied_at: new Date().toISOString(), replayed: false };
    },
    async withdrawPolicy(proposal, actorSubject) {
      if (proposal.actor_subject !== actorSubject || applied.has(proposal.proposal_id) || withdrawn.has(proposal.proposal_id)) throw new ProviderAPIError(409);
      withdrawn.add(proposal.proposal_id); return { schema_version: "1.0.0", organization_id: proposal.organization_id,
        request_id: `preview-withdraw-${proposal.proposal_id}`, proposal_id: proposal.proposal_id, actor_subject: actorSubject,
        withdrawn_at: new Date().toISOString(), replayed: false };
    },
    async initializePolicies() { throw new ProviderAPIError(409); },
    async runtimeStatus(candidate) {
      const checked = new Date(), available = candidate.configuration.identity_profile === "oidc_v1";
      const runtime = candidate.configuration.identity_profile === "oidc_v1" ? "oidc-login-session-v1" : candidate.configuration.identity_profile === "saml_brokered_v1" ? "saml-brokered-login-session-v1" : "directory-login-session-v1";
      return { schema_version: "1.0.0", organization_id: candidate.organization_id, provider_id: candidate.provider_id,
        provider_version: candidate.version, access_plane: candidate.access_plane, identity_profile: candidate.configuration.identity_profile,
        runtime_profile: runtime, availability: available ? "AVAILABLE" : "UNAVAILABLE", checked_at: checked.toISOString(),
        ...(available ? { observed_at: checked.toISOString(), valid_until: new Date(checked.getTime() + 60_000).toISOString() } : {}) };
    },
    async testDirectory(candidate, login, password) {
      if (candidate.configuration.identity_profile !== "ldap_v1" || login === "" || password === "") throw new ProviderAPIError(400);
      const current = candidates.find((value) => value.provider_id === candidate.provider_id);
      if (current === undefined || current.version !== candidate.version || !["DRAFT", "STAGED", "TESTED"].includes(current.state)) throw new ProviderAPIError(409);
      const at = new Date().toISOString();
      const tested = { ...current, state: "TESTED" as const, version: current.version + 1, latest_test_id: "synthetic-directory-test", updated_at: at };
      candidates = candidates.map((value) => value.provider_id === tested.provider_id ? tested : value);
      return structuredClone(tested);
    },
    async prepareCreate(input, organization) {
      if (organization !== "preview-organization") throw new ProviderAPIError(403);
      const draft = validateCreateDraft(input); buildCreateCommand(draft);
      if (candidates.some((candidate) => candidate.provider_id === draft.provider_id)) throw new ProviderAPIError(409);
      let cancelled = false; let result: Candidate | undefined;
      return { expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(), draft,
        async execute() {
          if (cancelled) throw new ProviderAPIError(409);
          if (result !== undefined) return structuredClone(result);
          const at = new Date().toISOString();
          result = { schema_version: "1.0.0", organization_id: organization, provider_id: draft.provider_id, display_name: draft.display_name,
            access_plane: draft.access_plane, state: "DRAFT", version: 1, configuration_digest: `sha3-384:${"f".repeat(96)}`,
            configuration: structuredClone(draft.configuration), created_at: at, updated_at: at };
          candidates = [...candidates, result].sort((left, right) => left.provider_id.localeCompare(right.provider_id));
          return structuredClone(result);
        }, cancel() { cancelled = true; },
      };
    } };
}
