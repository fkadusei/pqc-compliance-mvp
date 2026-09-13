import { parseBrowserSession, type BrowserSession } from "@pqcscan/api-client";
import type { components } from "./generated/schema";
import type { components as mutationComponents } from "./generated/mutations";
import type { components as policyComponents } from "./generated/policy";

export type Candidate = components["schemas"]["Candidate"];
export type BindingState = components["schemas"]["BindingState"];
export type RuntimeCapabilityStatus = components["schemas"]["RuntimeCapabilityStatus"];
export type Plane = Candidate["access_plane"];
export type CreateCommand = mutationComponents["schemas"]["Create"];
export type CreateDraft = Omit<CreateCommand, "schema_version" | "request_id">;
export type TransitionAction = "enable" | "rollback";
export type ChangePolicy = policyComponents["schemas"]["Policy"];
export type PolicyProposal = policyComponents["schemas"]["Proposal"];
export type PolicyProposalView = policyComponents["schemas"]["ProposalView"];
export type PolicyDraft = Pick<ChangePolicy, "minimum_strength" | "maximum_authentication_age_seconds" | "require_approval">;
export interface PreparedTransition {
  readonly expiresAt: string;
  execute(signal: AbortSignal): Promise<void>;
  cancel(): void;
}
export interface PreparedCreate {
  readonly expiresAt: string;
  readonly draft: CreateDraft;
  execute(signal: AbortSignal): Promise<Candidate>;
  cancel(): void;
}
export interface ProviderRepository {
  readonly mode: "fixture" | "same-origin";
  getSession(signal: AbortSignal): Promise<BrowserSession>;
  list(plane: Plane, organization: string, signal: AbortSignal): Promise<readonly Candidate[]>;
  binding(plane: Plane, organization: string, signal: AbortSignal): Promise<BindingState>;
  runtimeStatus(candidate: Candidate, signal: AbortSignal): Promise<RuntimeCapabilityStatus>;
  prepareCreate(draft: CreateDraft, organization: string, signal: AbortSignal): Promise<PreparedCreate>;
  startTest?(candidate: Candidate, signal: AbortSignal): Promise<string>;
  testDirectory?(candidate: Candidate, login: string, password: string, signal: AbortSignal): Promise<Candidate>;
  prepareTransition?(action: TransitionAction, candidate: Candidate, binding: BindingState, signal: AbortSignal): Promise<PreparedTransition>;
  readPolicy?(plane: Plane, organization: string, signal: AbortSignal): Promise<ChangePolicy>;
  listPolicyProposals?(plane: Plane, organization: string, signal: AbortSignal): Promise<readonly PolicyProposal[]>;
  listPolicyProposalHistory?(plane: Plane, organization: string, signal: AbortSignal): Promise<readonly PolicyProposalView[]>;
  proposePolicy?(draft: PolicyDraft, current: ChangePolicy, actorSubject: string, signal: AbortSignal): Promise<PolicyProposal>;
  approvePolicy?(proposal: PolicyProposal, approverSubject: string, signal: AbortSignal): Promise<policyComponents["schemas"]["ApprovalResult"]>;
  applyPolicy?(proposal: PolicyProposal, actorSubject: string, signal: AbortSignal): Promise<policyComponents["schemas"]["ApplyResult"]>;
  withdrawPolicy?(proposal: PolicyProposal, actorSubject: string, signal: AbortSignal): Promise<policyComponents["schemas"]["WithdrawalResult"]>;
  initializePolicies?(organization: string, signal: AbortSignal): Promise<policyComponents["schemas"]["InitializationResult"]>;
}
export class ProviderAPIError extends Error {
  constructor(readonly status: number) { super("Provider administration request unavailable"); }
}
const identifier = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u;
const text = (value: unknown, max = 512): value is string => typeof value === "string" && value.length > 0 && value.length <= max && value.trim() === value && !/\p{Cc}/u.test(value) && !/-----BEGIN[^\r\n]*PRIVATE KEY-----/u.test(value);
const oneOf = (value: unknown, choices: readonly string[]): boolean => typeof value === "string" && choices.includes(value);
const id = (value: unknown): value is string => text(value, 128) && identifier.test(value);
const date = (value: unknown): value is string => typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value) && Number.isFinite(Date.parse(value));
const version = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
function object(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ProviderAPIError(503);
  const result = value as Record<string, unknown>;
  if (required.some((key) => !Object.hasOwn(result, key)) || Object.keys(result).some((key) => !required.includes(key) && !optional.includes(key))) throw new ProviderAPIError(503);
  return result;
}
function https(value: unknown): boolean {
  if (!text(value, 2048)) return false;
  try { const url = new URL(value); return url.protocol === "https:" && url.username === "" && url.password === "" && url.hash === ""; } catch { return false; }
}
function reference(value: unknown, kind: "trust" | "custody"): value is string {
  return typeof value === "string" && new RegExp(`^${kind}:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`, "u").test(value);
}
function parseDirectoryConfiguration(input: unknown): components["schemas"]["DirectoryConfiguration"] {
  const value = object(input, ["schema_version", "endpoint", "transport_mode", "tls_profile", "server_name", "base_dn", "login_attribute", "user_object_class", "stable_id_attribute", "stable_id_kind", "group_strategy", "maximum_groups", "operation_timeout_seconds"]);
  if (value.schema_version !== "1.0.0" || !text(value.endpoint, 2048) || !oneOf(value.transport_mode, ["LDAPS", "STARTTLS"]) || value.tls_profile !== "directory-tls-server-auth-v1" ||
    value.stable_id_attribute !== "entryUUID" || value.stable_id_kind !== "ENTRY_UUID" || value.group_strategy !== "LDAP_MEMBEROF_ENTRY_UUID_V1" ||
    !text(value.server_name, 253) || value.server_name !== value.server_name.toLowerCase() || /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/u.test(value.server_name) || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u.test(value.server_name) ||
    !text(value.base_dn, 2048) || !text(value.login_attribute, 64) || !text(value.user_object_class, 64) ||
    !/^(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)$/u.test(value.login_attribute as string) ||
    !/^(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)$/u.test(value.user_object_class as string) ||
    typeof value.maximum_groups !== "number" || !Number.isInteger(value.maximum_groups) || value.maximum_groups < 1 || value.maximum_groups > 256 ||
    typeof value.operation_timeout_seconds !== "number" || !Number.isInteger(value.operation_timeout_seconds) || value.operation_timeout_seconds < 1 || value.operation_timeout_seconds > 15) throw new ProviderAPIError(503);
  try {
    const endpoint = new URL(value.endpoint as string);
    if (endpoint.username !== "" || endpoint.password !== "" || endpoint.pathname !== "" || endpoint.search !== "" || endpoint.hash !== "" || endpoint.port === "" ||
      endpoint.hostname !== value.server_name || (value.transport_mode === "LDAPS" ? endpoint.protocol !== "ldaps:" : endpoint.protocol !== "ldap:")) throw new ProviderAPIError(503);
  } catch (error) { if (error instanceof ProviderAPIError) throw error; throw new ProviderAPIError(503); }
  return value as unknown as components["schemas"]["DirectoryConfiguration"];
}
function parseConfiguration(input: unknown): Candidate["configuration"] {
  const configuration = object(input, ["identity_profile", "mfa_profile", "assurance_policy", "external_group_id", "public_trust_reference"], ["authority_url", "relying_party_id", "callback_url", "metadata_url", "group_claim", "required_acr", "required_amr", "maximum_authentication_age_seconds", "credential_reference", "directory"]);
  if (!oneOf(configuration.identity_profile, ["oidc_v1", "saml_brokered_v1", "ldap_v1"]) || !oneOf(configuration.mfa_profile, ["none", "identity_provider_mfa_v1", "identity_provider_phishing_resistant_v1"]) || !oneOf(configuration.assurance_policy, ["baseline", "enhanced", "high_assurance"]) || !text(configuration.external_group_id) || !reference(configuration.public_trust_reference, "trust")) throw new ProviderAPIError(503);
  if (configuration.identity_profile === "ldap_v1") {
    if (configuration.mfa_profile !== "none" || configuration.assurance_policy !== "baseline" || !reference(configuration.credential_reference, "custody") ||
      configuration.directory === undefined || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(configuration.external_group_id as string) ||
      configuration.external_group_id === "00000000-0000-0000-0000-000000000000" ||
      ["authority_url", "relying_party_id", "callback_url", "metadata_url", "group_claim", "required_acr", "required_amr", "maximum_authentication_age_seconds"].some((key) => Object.hasOwn(configuration, key))) throw new ProviderAPIError(503);
    parseDirectoryConfiguration(configuration.directory);
    return configuration as unknown as Candidate["configuration"];
  }
  if (configuration.directory !== undefined || !https(configuration.authority_url) || !https(configuration.callback_url) || (configuration.metadata_url !== undefined && !https(configuration.metadata_url))) throw new ProviderAPIError(503);
  for (const key of ["relying_party_id", "group_claim", "external_group_id", "required_acr", "public_trust_reference"]) if (!text(configuration[key])) throw new ProviderAPIError(503);
  if (configuration.assurance_policy === "enhanced" && configuration.mfa_profile === "none" || configuration.assurance_policy === "high_assurance" && configuration.mfa_profile !== "identity_provider_phishing_resistant_v1") throw new ProviderAPIError(503);
  if (configuration.credential_reference !== undefined && !text(configuration.credential_reference, 256)) throw new ProviderAPIError(503);
  if (!reference(configuration.public_trust_reference, "trust") ||
    configuration.credential_reference !== undefined && (typeof configuration.credential_reference !== "string" || !/^custody:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$/u.test(configuration.credential_reference)) ||
    typeof configuration.group_claim !== "string" || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/u.test(configuration.group_claim)) throw new ProviderAPIError(503);
  const amr = configuration.required_amr;
  if (!Array.isArray(amr) || amr.length < 1 || amr.length > 16 || amr.some((item: unknown) => !text(item, 128)) || new Set(amr).size !== amr.length || [...amr].sort().some((item, index) => item !== amr[index]) || !version(configuration.maximum_authentication_age_seconds) || configuration.maximum_authentication_age_seconds < 60 || configuration.maximum_authentication_age_seconds > 600) throw new ProviderAPIError(503);
  return configuration as unknown as Candidate["configuration"];
}
export function parseCandidate(input: unknown, organization: string, plane: Plane): Candidate {
  const value = object(input, ["schema_version", "organization_id", "provider_id", "display_name", "access_plane", "state", "version", "configuration_digest", "configuration", "created_at", "updated_at"], ["latest_test_id", "activated_at", "disabled_at", "revoked_at"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== organization || value.access_plane !== plane || !id(value.provider_id) || !text(value.display_name, 128) || !version(value.version) || typeof value.configuration_digest !== "string" || !/^sha3-384:[0-9a-f]{96}$/u.test(value.configuration_digest) || !date(value.created_at) || !date(value.updated_at) || Date.parse(value.updated_at) < Date.parse(value.created_at)) throw new ProviderAPIError(503);
  const configuration = parseConfiguration(value.configuration);
  if (value.latest_test_id !== undefined && !id(value.latest_test_id)) throw new ProviderAPIError(503);
  for (const key of ["activated_at", "disabled_at", "revoked_at"]) { const at = value[key]; if (at !== undefined && (!date(at) || Date.parse(at) < Date.parse(value.created_at) || Date.parse(at) > Date.parse(value.updated_at))) throw new ProviderAPIError(503); }
  switch (value.state) {
    case "DRAFT": case "STAGED": if (value.latest_test_id !== undefined) throw new ProviderAPIError(503); // falls through to common chronology below
      if (value.activated_at !== undefined || value.disabled_at !== undefined || value.revoked_at !== undefined) throw new ProviderAPIError(503); break;
    case "TESTED": if (!id(value.latest_test_id) || value.activated_at !== undefined || value.disabled_at !== undefined || value.revoked_at !== undefined) throw new ProviderAPIError(503); break;
    case "ACTIVE": if (!id(value.latest_test_id) || value.activated_at === undefined || value.disabled_at !== undefined || value.revoked_at !== undefined) throw new ProviderAPIError(503); break;
    case "DISABLED": if (!id(value.latest_test_id) || !date(value.activated_at) || !date(value.disabled_at) || value.revoked_at !== undefined || Date.parse(value.disabled_at) < Date.parse(value.activated_at)) throw new ProviderAPIError(503); break;
    case "REVOKED": if (!date(value.revoked_at) || value.disabled_at !== undefined || (date(value.activated_at) && Date.parse(value.revoked_at) < Date.parse(value.activated_at))) throw new ProviderAPIError(503); break;
    default: throw new ProviderAPIError(503);
  }
  // The server verifies the configuration digest. The browser validates shape,
  // ownership and chronology, never recomputes policy or cryptographic posture.
  return value as unknown as Candidate;
}

export function validateCreateDraft(input: unknown): CreateDraft {
  const value = object(input, ["provider_id", "display_name", "access_plane", "configuration"]);
  if (!id(value.provider_id) || value.provider_id === "local-managed" || !text(value.display_name, 128) || !oneOf(value.access_plane, ["ADMINISTRATION", "USER"])) throw new ProviderAPIError(400);
  const configuration = parseConfiguration(value.configuration);
  const draft = { provider_id: value.provider_id, display_name: value.display_name, access_plane: value.access_plane, configuration } as CreateDraft;
  if (new TextEncoder().encode(JSON.stringify(draft)).byteLength > 30 * 1024) throw new ProviderAPIError(400);
  return structuredClone(draft);
}

export function buildCreateCommand(draft: CreateDraft, randomUUID: () => string = () => globalThis.crypto.randomUUID()): CreateCommand {
  const validated = validateCreateDraft(draft);
  let uuid: string;
  try { uuid = randomUUID(); } catch { throw new ProviderAPIError(503); }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(uuid)) throw new ProviderAPIError(503);
  return { schema_version: "1.0.0", request_id: `provider-create-${uuid}`, ...validated };
}
export function parseCandidateList(input: unknown, organization: string, plane: Plane): readonly Candidate[] {
  const value = object(input, ["schema_version", "candidates"]);
  if (value.schema_version !== "1.0.0" || !Array.isArray(value.candidates) || value.candidates.length > 64) throw new ProviderAPIError(503);
  const candidates = value.candidates.map((candidate: unknown) => parseCandidate(candidate, organization, plane));
  if (candidates.some((candidate, index) => index > 0 && candidates[index - 1]!.provider_id >= candidate.provider_id)) throw new ProviderAPIError(503);
  return candidates;
}

export function parseBindingState(input: unknown, organization: string, plane: Plane): BindingState {
  const value = object(input, ["schema_version", "organization_id", "access_plane", "observed_at", "binding_version", "current"], ["rollback"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== organization || value.access_plane !== plane ||
    !date(value.observed_at) || typeof value.binding_version !== "number" || !Number.isSafeInteger(value.binding_version) || value.binding_version < 0) throw new ProviderAPIError(503);
  const current = object(value.current, ["source", "provider_id", "provider_version", "identity_profile"]);
  if (!oneOf(current.source, ["INSTALLED_MANAGED_LOCAL", "EXTERNAL_CANDIDATE"]) || !id(current.provider_id) || !version(current.provider_version) ||
    !oneOf(current.identity_profile, ["local_managed_v1", "oidc_v1", "saml_brokered_v1", "ldap_v1"]) ||
    (current.source === "INSTALLED_MANAGED_LOCAL" ? current.provider_id !== "local-managed" || current.identity_profile !== "local_managed_v1" :
      current.provider_id === "local-managed" || current.identity_profile === "local_managed_v1")) throw new ProviderAPIError(503);
  let rollback: components["schemas"]["RollbackState"] | undefined;
  if (value.rollback !== undefined) {
    const parsed = object(value.rollback, ["provider_id", "provider_version", "source", "expires_at", "eligible"]);
    if (!id(parsed.provider_id) || !version(parsed.provider_version) || !oneOf(parsed.source, ["INSTALLED_MANAGED_LOCAL", "EXTERNAL_CANDIDATE"]) ||
      !date(parsed.expires_at) || typeof parsed.eligible !== "boolean" || parsed.provider_id === current.provider_id ||
      (parsed.source === "INSTALLED_MANAGED_LOCAL") !== (parsed.provider_id === "local-managed") ||
      parsed.eligible && Date.parse(parsed.expires_at) <= Date.parse(value.observed_at)) throw new ProviderAPIError(503);
    rollback = parsed as unknown as components["schemas"]["RollbackState"];
  }
  if (value.binding_version === 0 ? current.source !== "INSTALLED_MANAGED_LOCAL" || rollback !== undefined : rollback === undefined) throw new ProviderAPIError(503);
  return { schema_version: "1.0.0", organization_id: organization, access_plane: plane, observed_at: value.observed_at, binding_version: value.binding_version,
    current: current as unknown as components["schemas"]["ProviderReference"], ...(rollback === undefined ? {} : { rollback }) };
}

export function validateBindingCandidates(binding: BindingState, candidates: readonly Candidate[]): void {
  const active = candidates.filter((candidate) => candidate.state === "ACTIVE");
  if (binding.current.source === "EXTERNAL_CANDIDATE") {
    const current = active.find((candidate) => candidate.provider_id === binding.current.provider_id);
    if (active.length !== 1 || current === undefined || current.version !== binding.current.provider_version ||
      current.configuration.identity_profile !== binding.current.identity_profile) throw new ProviderAPIError(503);
  } else if (active.length !== 0) throw new ProviderAPIError(503);
  if (binding.rollback?.source === "EXTERNAL_CANDIDATE") {
    const previous = candidates.find((candidate) => candidate.provider_id === binding.rollback?.provider_id);
    if (previous === undefined || previous.state !== "DISABLED" || previous.version !== binding.rollback.provider_version) throw new ProviderAPIError(503);
  }
}

export function parseRuntimeCapabilityStatus(input: unknown, candidate: Candidate): RuntimeCapabilityStatus {
  const value = object(input, ["schema_version", "organization_id", "provider_id", "provider_version", "access_plane", "identity_profile", "runtime_profile", "availability", "checked_at"], ["observed_at", "valid_until"]);
  const expectedRuntime = candidate.configuration.identity_profile === "oidc_v1" ? "oidc-login-session-v1" :
    candidate.configuration.identity_profile === "saml_brokered_v1" ? "saml-brokered-login-session-v1" : "directory-login-session-v1";
  if (value.schema_version !== "1.0.0" || value.organization_id !== candidate.organization_id ||
    value.provider_id !== candidate.provider_id || value.provider_version !== candidate.version ||
    value.access_plane !== candidate.access_plane || value.identity_profile !== candidate.configuration.identity_profile ||
    value.runtime_profile !== expectedRuntime || !oneOf(value.availability, ["AVAILABLE", "UNAVAILABLE"]) || !date(value.checked_at)) throw new ProviderAPIError(503);
  if (value.availability === "UNAVAILABLE") {
    if (value.observed_at !== undefined || value.valid_until !== undefined) throw new ProviderAPIError(503);
  } else if (!date(value.observed_at) || !date(value.valid_until) || Date.parse(value.observed_at) > Date.parse(value.checked_at) ||
    Date.parse(value.valid_until) <= Date.parse(value.checked_at) || Date.parse(value.valid_until) - Date.parse(value.observed_at) > 300_000) throw new ProviderAPIError(503);
  return value as unknown as RuntimeCapabilityStatus;
}
export function parseCSRFCookie(cookieHeader: string): string {
  const matches = cookieHeader.split(";").map((part) => part.trim()).filter((part) => part.startsWith("__Host-pqcscan-csrf=")).map((part) => part.slice("__Host-pqcscan-csrf=".length));
  if (matches.length !== 1 || !/^[A-Za-z0-9_-]{43}$/u.test(matches[0]!)) throw new ProviderAPIError(401);
  return matches[0]!;
}

const policyDigest = (value: unknown): value is string => typeof value === "string" && /^sha3-384:[0-9a-f]{96}$/u.test(value);

export function parseChangePolicy(input: unknown, organization: string, plane: Plane): ChangePolicy {
  const value = object(input, ["schema_version", "organization_id", "access_plane", "version", "minimum_strength", "maximum_authentication_age_seconds", "require_approval", "policy_digest"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== organization || value.access_plane !== plane ||
    !version(value.version) || !oneOf(value.minimum_strength, ["AAL1", "AAL2", "AAL3"]) ||
    typeof value.maximum_authentication_age_seconds !== "number" || !Number.isSafeInteger(value.maximum_authentication_age_seconds) ||
    value.maximum_authentication_age_seconds < 60 || value.maximum_authentication_age_seconds > 86_400 ||
    typeof value.require_approval !== "boolean" || !policyDigest(value.policy_digest)) throw new ProviderAPIError(503);
  return value as unknown as ChangePolicy;
}

export function parsePolicyProposal(input: unknown, organization: string, plane: Plane): PolicyProposal {
  const value = object(input, ["schema_version", "organization_id", "proposal_id", "actor_subject", "current_policy", "proposed_policy", "command_digest", "impact", "created_at", "expires_at", "replayed"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== organization || !id(value.proposal_id) ||
    !text(value.actor_subject) || !policyDigest(value.command_digest) || !oneOf(value.impact, ["TIGHTENING", "RELAXING", "MIXED"]) ||
    !date(value.created_at) || !date(value.expires_at) || Date.parse(value.expires_at) - Date.parse(value.created_at) !== 900_000 ||
    typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  const current = parseChangePolicy(value.current_policy, organization, plane);
  const proposed = parseChangePolicy(value.proposed_policy, organization, plane);
  if (proposed.version !== current.version + 1 || proposed.policy_digest === current.policy_digest) throw new ProviderAPIError(503);
  return value as unknown as PolicyProposal;
}

export function parsePolicyProposalList(input: unknown, organization: string, plane: Plane): readonly PolicyProposal[] {
  const value = object(input, ["schema_version", "proposals"]);
  if (value.schema_version !== "1.0.0" || !Array.isArray(value.proposals) || value.proposals.length > 64) throw new ProviderAPIError(503);
  const proposals = value.proposals.map((proposal) => parsePolicyProposal(proposal, organization, plane));
  for (let index = 1; index < proposals.length; index++) {
    const previous = proposals[index - 1]!, current = proposals[index]!;
    if (Date.parse(previous.created_at) > Date.parse(current.created_at) ||
      previous.created_at === current.created_at && previous.proposal_id >= current.proposal_id) throw new ProviderAPIError(503);
  }
  return proposals;
}

export function parsePolicyProposalHistory(input: unknown, organization: string, plane: Plane): readonly PolicyProposalView[] {
  const value = object(input, ["schema_version", "history"]);
  if (value.schema_version !== "1.0.0" || !Array.isArray(value.history) || value.history.length > 64) throw new ProviderAPIError(503);
  const history = value.history.map((inputView) => {
    const view = object(inputView, ["proposal", "status"]);
    if (!oneOf(view.status, ["AWAITING_APPROVAL", "READY_TO_ACTIVATE", "APPLIED", "WITHDRAWN", "SUPERSEDED", "EXPIRED"])) throw new ProviderAPIError(503);
    return { proposal: parsePolicyProposal(view.proposal, organization, plane), status: view.status } as PolicyProposalView;
  });
  for (let index = 1; index < history.length; index++) {
    const previous = history[index - 1]!.proposal, current = history[index]!.proposal;
    if (Date.parse(previous.created_at) < Date.parse(current.created_at) ||
      previous.created_at === current.created_at && previous.proposal_id <= current.proposal_id) throw new ProviderAPIError(503);
  }
  return history;
}

function policyActionRequest(proposal: PolicyProposal, prefix: "approve" | "apply" | "withdraw"): policyComponents["schemas"]["ActionRequest"] {
  return { schema_version: "1.0.0", request_id: policyRequestID(prefix), proposal_id: proposal.proposal_id,
    expected_policy_version: proposal.current_policy.version, expected_policy_digest: proposal.current_policy.policy_digest,
    expected_command_digest: proposal.command_digest };
}

function policyRequestID(prefix: string): string {
  let uuid: string;
  try { uuid = globalThis.crypto.randomUUID(); } catch { throw new ProviderAPIError(503); }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(uuid)) throw new ProviderAPIError(503);
  return `provider-policy-${prefix}-${uuid}`;
}

function parsePolicyApproval(input: unknown, proposal: PolicyProposal, approverSubject: string): policyComponents["schemas"]["ApprovalResult"] {
  const value = object(input, ["schema_version", "organization_id", "approval_id", "proposal_id", "access_plane", "actor_subject", "approver_subject", "command_digest", "policy_digest", "approved_at", "expires_at", "replayed"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== proposal.organization_id || !id(value.approval_id) ||
    value.proposal_id !== proposal.proposal_id || value.access_plane !== proposal.current_policy.access_plane ||
    value.actor_subject !== proposal.actor_subject || value.approver_subject !== approverSubject || approverSubject === proposal.actor_subject ||
    value.command_digest !== proposal.command_digest || value.policy_digest !== proposal.current_policy.policy_digest ||
    !date(value.approved_at) || !date(value.expires_at) || Date.parse(value.expires_at) <= Date.parse(value.approved_at) ||
    Date.parse(value.expires_at) - Date.parse(value.approved_at) > 300_000 || typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  return value as unknown as policyComponents["schemas"]["ApprovalResult"];
}

function parsePolicyApply(input: unknown, proposal: PolicyProposal): policyComponents["schemas"]["ApplyResult"] {
  const value = object(input, ["schema_version", "request_id", "proposal_id", "previous_policy_digest", "policy", "applied_at", "replayed"]);
  const policy = parseChangePolicy(value.policy, proposal.organization_id, proposal.current_policy.access_plane);
  if (value.schema_version !== "1.0.0" || !id(value.request_id) || value.proposal_id !== proposal.proposal_id ||
    value.previous_policy_digest !== proposal.current_policy.policy_digest || policy.version !== proposal.proposed_policy.version ||
    policy.minimum_strength !== proposal.proposed_policy.minimum_strength ||
    policy.maximum_authentication_age_seconds !== proposal.proposed_policy.maximum_authentication_age_seconds ||
    policy.require_approval !== proposal.proposed_policy.require_approval || policy.policy_digest !== proposal.proposed_policy.policy_digest ||
    !date(value.applied_at) || typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  return value as unknown as policyComponents["schemas"]["ApplyResult"];
}

function parsePolicyWithdrawal(input: unknown, proposal: PolicyProposal, actorSubject: string): policyComponents["schemas"]["WithdrawalResult"] {
  const value = object(input, ["schema_version", "organization_id", "request_id", "proposal_id", "actor_subject", "withdrawn_at", "replayed"]);
  if (value.schema_version !== "1.0.0" || value.organization_id !== proposal.organization_id || !id(value.request_id) ||
    value.proposal_id !== proposal.proposal_id || value.actor_subject !== actorSubject || actorSubject !== proposal.actor_subject ||
    !date(value.withdrawn_at) || typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  return value as unknown as policyComponents["schemas"]["WithdrawalResult"];
}

function parsePolicyInitialization(input: unknown, organization: string): policyComponents["schemas"]["InitializationResult"] {
  const value = object(input, ["schema_version", "request_id", "policies", "initialized_at", "replayed"]);
  if (value.schema_version !== "1.0.0" || !id(value.request_id) || !Array.isArray(value.policies) || value.policies.length !== 2 ||
    !date(value.initialized_at) || typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  parseChangePolicy(value.policies[0], organization, "ADMINISTRATION");
  parseChangePolicy(value.policies[1], organization, "USER");
  return value as unknown as policyComponents["schemas"]["InitializationResult"];
}

function parseConfirmation(input: unknown): mutationComponents["schemas"]["Confirmation"] {
  const value = object(input, ["schema_version", "confirmation", "expires_at"]);
  if (value.schema_version !== "1.0.0" || typeof value.confirmation !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(value.confirmation) || !date(value.expires_at)) throw new ProviderAPIError(503);
  return value as unknown as mutationComponents["schemas"]["Confirmation"];
}

function parseCreateResult(input: unknown, organization: string, draft: CreateDraft): Candidate {
  const value = object(input, ["candidate", "replayed"]);
  if (typeof value.replayed !== "boolean") throw new ProviderAPIError(503);
  const candidate = parseCandidate(value.candidate, organization, draft.access_plane);
  if (candidate.provider_id !== draft.provider_id || candidate.display_name !== draft.display_name || candidate.state !== "DRAFT" || candidate.version !== 1 || !sameConfiguration(candidate.configuration, draft.configuration)) throw new ProviderAPIError(503);
  return candidate;
}

function sameConfiguration(left: Candidate["configuration"], right: Candidate["configuration"]): boolean {
  for (const key of ["identity_profile", "mfa_profile", "assurance_policy", "authority_url", "relying_party_id", "callback_url", "metadata_url", "group_claim", "external_group_id", "required_acr", "maximum_authentication_age_seconds", "public_trust_reference", "credential_reference"] as const) {
    if (left[key] !== right[key]) return false;
  }
  const leftAMR = left.required_amr ?? [], rightAMR = right.required_amr ?? [];
  if (leftAMR.length !== rightAMR.length || leftAMR.some((value, index) => value !== rightAMR[index])) return false;
  const leftDirectory = left.directory, rightDirectory = right.directory;
  if ((leftDirectory === undefined) !== (rightDirectory === undefined)) return false;
  if (leftDirectory !== undefined && rightDirectory !== undefined) {
    for (const key of ["schema_version", "endpoint", "transport_mode", "tls_profile", "server_name", "base_dn", "login_attribute", "user_object_class", "stable_id_attribute", "stable_id_kind", "group_strategy", "maximum_groups", "operation_timeout_seconds"] as const) {
      if (leftDirectory[key] !== rightDirectory[key]) return false;
    }
  }
  return true;
}

export function buildTransitionCommand(action: TransitionAction, candidate: Candidate, binding: BindingState, at = Date.now()): mutationComponents["schemas"]["Enable"] | mutationComponents["schemas"]["Rollback"] {
  parseCandidate(candidate, candidate.organization_id, candidate.access_plane);
  parseBindingState(binding, candidate.organization_id, candidate.access_plane);
  let uuid: string;
  try { uuid = globalThis.crypto.randomUUID(); } catch { throw new ProviderAPIError(503); }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(uuid)) throw new ProviderAPIError(503);
  const base = { schema_version: "1.0.0" as const, request_id: `provider-${action}-${uuid}`, provider_id: candidate.provider_id, expected_provider_version: candidate.version };
  if (action === "enable") {
    if (candidate.state !== "TESTED" || candidate.latest_test_id === undefined || binding.current.provider_id === candidate.provider_id) throw new ProviderAPIError(409);
    return { ...base, test_id: candidate.latest_test_id, expected_current_provider_id: binding.current.provider_id, expected_current_provider_version: binding.current.provider_version };
  }
  if (action !== "rollback" || candidate.state !== "ACTIVE" || binding.current.provider_id !== candidate.provider_id || binding.current.provider_version !== candidate.version || binding.rollback?.eligible !== true || Date.parse(binding.rollback.expires_at) <= at) throw new ProviderAPIError(409);
  return { ...base, expected_binding_version: binding.binding_version, expected_previous_provider_id: binding.rollback.provider_id, expected_previous_provider_version: binding.rollback.provider_version };
}

export function validateTransitionResult(input: unknown, action: TransitionAction, before: Candidate, snapshot: BindingState): void {
  const result = object(input, ["candidate", "replayed", "binding"], ["replaced_candidate", "restored_candidate"]);
  if (typeof result.replayed !== "boolean") throw new ProviderAPIError(503);
  const candidate = parseCandidate(result.candidate, before.organization_id, before.access_plane);
  if (candidate.provider_id !== before.provider_id || candidate.version !== before.version + 1 || candidate.configuration_digest !== before.configuration_digest || !sameConfiguration(candidate.configuration, before.configuration) || candidate.latest_test_id !== before.latest_test_id || candidate.created_at !== before.created_at) throw new ProviderAPIError(503);
  const binding = object(result.binding, ["schema_version", "organization_id", "access_plane", "provider_id", "provider_version", "version", "previous_provider_id", "previous_provider_version", "previous_source", "activated_at", "rollback_expires_at"]);
  if (!version(binding.version) || candidate.display_name !== before.display_name || candidate.updated_at !== binding.activated_at || Date.parse(candidate.updated_at) <= Date.parse(before.updated_at) || (action === "enable" ? candidate.activated_at !== candidate.updated_at : candidate.disabled_at !== candidate.updated_at)) throw new ProviderAPIError(503);
  if (binding.schema_version !== "1.0.0" || binding.organization_id !== before.organization_id || binding.access_plane !== before.access_plane || binding.version !== snapshot.binding_version + 1 || !version(binding.provider_version) || !version(binding.previous_provider_version) || !date(binding.activated_at) || !date(binding.rollback_expires_at) || Date.parse(binding.rollback_expires_at) <= Date.parse(binding.activated_at) || Date.parse(binding.rollback_expires_at) - Date.parse(binding.activated_at) > 1_800_000) throw new ProviderAPIError(503);
  if (action === "enable") {
    const replaced = snapshot.current.source === "EXTERNAL_CANDIDATE";
    if (candidate.state !== "ACTIVE" || binding.provider_id !== candidate.provider_id || binding.provider_version !== candidate.version || binding.previous_provider_id !== snapshot.current.provider_id || binding.previous_provider_version !== snapshot.current.provider_version + (replaced ? 1 : 0) || binding.previous_source !== snapshot.current.source || result.restored_candidate !== undefined || (result.replaced_candidate !== undefined) !== replaced) throw new ProviderAPIError(503);
    if (replaced) { const prior = parseCandidate(result.replaced_candidate, before.organization_id, before.access_plane); if (prior.provider_id !== snapshot.current.provider_id || prior.version !== binding.previous_provider_version || prior.state !== "DISABLED") throw new ProviderAPIError(503); }
  } else {
    const previous = snapshot.rollback;
    if (previous === undefined) throw new ProviderAPIError(503);
    const restored = previous.source === "EXTERNAL_CANDIDATE";
    if (candidate.state !== "DISABLED" || binding.provider_id !== previous.provider_id || binding.provider_version !== previous.provider_version + (restored ? 1 : 0) || binding.previous_provider_id !== before.provider_id || binding.previous_provider_version !== candidate.version || binding.previous_source !== "EXTERNAL_CANDIDATE" || result.replaced_candidate !== undefined || (result.restored_candidate !== undefined) !== restored) throw new ProviderAPIError(503);
    if (restored) { const prior = parseCandidate(result.restored_candidate, before.organization_id, before.access_plane); if (prior.provider_id !== previous.provider_id || prior.version !== binding.provider_version || prior.state !== "ACTIVE") throw new ProviderAPIError(503); }
  }
}

export function createPrivateProviderRepository(origin = globalThis.location.origin, fetcher: typeof fetch = globalThis.fetch,
  cookieSource: () => string = () => globalThis.document.cookie): ProviderRepository {
  async function exchange(path: string, signal: AbortSignal, method: "GET" | "POST" = "GET", body?: string,
    extraHeaders: Readonly<Record<string, string>> = {}, mediaType = "application/json", timeoutMilliseconds = 15_000): Promise<unknown> {
    try {
      const configured = new URL(origin);
      if (configured.protocol !== "https:" || configured.origin !== origin) throw new ProviderAPIError(503);
      const response = await fetcher(origin + path, { method, credentials: "same-origin", cache: "no-store", redirect: "error", headers: { Accept: "application/json", ...(body === undefined ? {} : { "Content-Type": mediaType }), ...extraHeaders }, ...(body === undefined ? {} : { body }), signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMilliseconds)]) });
      if (!response.ok) { await response.body?.cancel(); throw new ProviderAPIError([400, 401, 403, 409, 429, 503].includes(response.status) ? response.status : 503); }
      if (response.redirected || response.url !== "" && new URL(response.url).origin !== origin || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json" || response.body === null) { await response.body?.cancel(); throw new ProviderAPIError(503); }
      const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
      try { for (;;) { const chunk = await reader.read(); if (chunk.done) break; size += chunk.value.byteLength; if (size > 2 * 1024 * 1024) { await reader.cancel(); throw new ProviderAPIError(503); } chunks.push(chunk.value); } } finally { reader.releaseLock(); }
      const bytes = new Uint8Array(size); let offset = 0; for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
    } catch (error) { if (signal.aborted) throw error; if (error instanceof ProviderAPIError) throw error; throw new ProviderAPIError(503); }
  }
  return {
    mode: "same-origin",
    async readPolicy(plane, organization, signal) {
      if (!id(organization) || !["ADMINISTRATION", "USER"].includes(plane)) throw new ProviderAPIError(503);
      return parseChangePolicy(await exchange(`/admin/api/identity-provider-change-policy?plane=${plane}`, signal), organization, plane);
    },
    async listPolicyProposals(plane, organization, signal) {
      if (!id(organization) || !["ADMINISTRATION", "USER"].includes(plane)) throw new ProviderAPIError(503);
      return parsePolicyProposalList(await exchange(`/admin/api/identity-provider-change-policy/proposals?plane=${plane}`, signal), organization, plane);
    },
    async listPolicyProposalHistory(plane, organization, signal) {
      if (!id(organization) || !["ADMINISTRATION", "USER"].includes(plane)) throw new ProviderAPIError(503);
      return parsePolicyProposalHistory(await exchange(`/admin/api/identity-provider-change-policy/proposal-history?plane=${plane}`, signal), organization, plane);
    },
    async proposePolicy(draft, current, actorSubject, signal) {
      parseChangePolicy(current, current.organization_id, current.access_plane);
      if (!text(actorSubject) || !oneOf(draft.minimum_strength, ["AAL1", "AAL2", "AAL3"]) ||
        !Number.isSafeInteger(draft.maximum_authentication_age_seconds) || draft.maximum_authentication_age_seconds < 60 ||
        draft.maximum_authentication_age_seconds > 86_400 || typeof draft.require_approval !== "boolean") throw new ProviderAPIError(400);
      const request: policyComponents["schemas"]["ProposalRequest"] = { schema_version: "1.0.0", request_id: policyRequestID("proposal"),
        access_plane: current.access_plane, expected_policy_version: current.version, expected_policy_digest: current.policy_digest,
        minimum_strength: draft.minimum_strength, maximum_authentication_age_seconds: draft.maximum_authentication_age_seconds,
        require_approval: draft.require_approval };
      const result = parsePolicyProposal(await exchange("/admin/api/identity-provider-change-policy/proposals", signal, "POST", JSON.stringify(request),
        { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), current.organization_id, current.access_plane);
      if (result.actor_subject !== actorSubject || result.current_policy.policy_digest !== current.policy_digest ||
        result.proposed_policy.minimum_strength !== draft.minimum_strength ||
        result.proposed_policy.maximum_authentication_age_seconds !== draft.maximum_authentication_age_seconds ||
        result.proposed_policy.require_approval !== draft.require_approval) throw new ProviderAPIError(503);
      return result;
    },
    async approvePolicy(input, approverSubject, signal) {
      const proposal = parsePolicyProposal(structuredClone(input), input.organization_id, input.current_policy.access_plane);
      const request = policyActionRequest(proposal, "approve");
      return parsePolicyApproval(await exchange("/admin/api/identity-provider-change-policy/approve", signal, "POST", JSON.stringify(request),
        { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), proposal, approverSubject);
    },
    async applyPolicy(input, actorSubject, signal) {
      const proposal = parsePolicyProposal(structuredClone(input), input.organization_id, input.current_policy.access_plane);
      if (proposal.actor_subject !== actorSubject) throw new ProviderAPIError(403);
      const request = policyActionRequest(proposal, "apply");
      return parsePolicyApply(await exchange("/admin/api/identity-provider-change-policy/apply", signal, "POST", JSON.stringify(request),
        { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), proposal);
    },
    async withdrawPolicy(input, actorSubject, signal) {
      const proposal = parsePolicyProposal(structuredClone(input), input.organization_id, input.current_policy.access_plane);
      if (proposal.actor_subject !== actorSubject) throw new ProviderAPIError(403);
      const request = policyActionRequest(proposal, "withdraw");
      return parsePolicyWithdrawal(await exchange("/admin/api/identity-provider-change-policy/withdraw", signal, "POST", JSON.stringify(request),
        { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), proposal, actorSubject);
    },
    async initializePolicies(organization, signal) {
      if (!id(organization)) throw new ProviderAPIError(403);
      const request: policyComponents["schemas"]["InitializationRequest"] = { schema_version: "1.0.0", request_id: policyRequestID("initialize") };
      return parsePolicyInitialization(await exchange("/admin/api/identity-provider-change-policy/initialize", signal, "POST", JSON.stringify(request),
        { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), organization);
    },
    async prepareTransition(action, input, snapshot, signal) {
      const candidate = structuredClone(input), binding = structuredClone(snapshot);
      const command = buildTransitionCommand(action, candidate, binding);
      const csrf = parseCSRFCookie(cookieSource());
      const confirmation = parseConfirmation(await exchange(`/admin/api/identity-providers/confirm/${action}`, signal, "POST", JSON.stringify(command), { "X-CSRF-Token": csrf }));
      let bearer: string | undefined = confirmation.confirmation;
      return {
        expiresAt: confirmation.expires_at,
        async execute(executeSignal) {
          if (bearer === undefined) throw new ProviderAPIError(409);
          try {
            const response = await exchange(`/admin/api/identity-providers/execute/${action}`, executeSignal, "POST", JSON.stringify(command), { "X-CSRF-Token": csrf, "X-Provider-Confirmation": bearer });
            validateTransitionResult(response, action, candidate, binding); bearer = undefined;
          } catch (error) { if (error instanceof ProviderAPIError && [400, 401, 403, 409].includes(error.status)) bearer = undefined; throw error; }
        },
        cancel() { bearer = undefined; },
      };
    },
    async startTest(candidate, signal) {
      parseCandidate(candidate, candidate.organization_id, candidate.access_plane);
      if (!["DRAFT", "STAGED", "TESTED"].includes(candidate.state)) throw new ProviderAPIError(409);
      if (candidate.configuration.identity_profile === "ldap_v1") throw new ProviderAPIError(409);
      const uuid = globalThis.crypto.randomUUID();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(uuid)) throw new ProviderAPIError(503);
      const command: mutationComponents["schemas"]["Test"] = { schema_version: "1.0.0", request_id: `provider-test-${uuid}`, test_id: `provider-test-${uuid}`, provider_id: candidate.provider_id, expected_provider_version: candidate.version };
      const result = object(await exchange("/admin/api/identity-providers/test/start", signal, "POST", JSON.stringify(command), { "X-CSRF-Token": parseCSRFCookie(cookieSource()) }), ["authorization_url"]);
      if (typeof result.authorization_url !== "string" || result.authorization_url.length > 8192) throw new ProviderAPIError(503);
      const destination = new URL(result.authorization_url);
      if (destination.protocol !== "https:" || destination.username !== "" || destination.password !== "" || destination.hash !== "") throw new ProviderAPIError(503);
      return destination.href;
    },
    async testDirectory(input, loginInput, passwordInput, signal) {
      const candidate = parseCandidate(structuredClone(input), input.organization_id, input.access_plane);
      if (candidate.configuration.identity_profile !== "ldap_v1" || !["DRAFT", "STAGED", "TESTED"].includes(candidate.state) ||
        !text(loginInput, 256) || typeof passwordInput !== "string" || passwordInput.length < 1 || passwordInput.length > 1024) throw new ProviderAPIError(400);
      let uuid: string;
      try { uuid = globalThis.crypto.randomUUID(); } catch { throw new ProviderAPIError(503); }
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(uuid)) throw new ProviderAPIError(503);
      const command: mutationComponents["schemas"]["Test"] = { schema_version: "1.0.0", request_id: `provider-directory-test-${uuid}`,
        test_id: `provider-directory-test-${uuid}`, provider_id: candidate.provider_id, expected_provider_version: candidate.version };
      const csrf = parseCSRFCookie(cookieSource());
      const confirmation = parseConfirmation(await exchange("/admin/api/identity-providers/confirm/test", signal, "POST", JSON.stringify(command), { "X-CSRF-Token": csrf }));
      const form = new URLSearchParams();
      form.set("schema_version", command.schema_version); form.set("request_id", command.request_id); form.set("test_id", command.test_id);
      form.set("provider_id", command.provider_id); form.set("expected_provider_version", String(command.expected_provider_version));
      form.set("login", loginInput); form.set("password", passwordInput);
      let requestBody = form.toString();
      form.set("password", ""); form.set("login", "");
      let raw: unknown;
      try {
        raw = await exchange("/admin/api/identity-providers/test/directory", signal, "POST", requestBody,
          { "X-CSRF-Token": csrf, "X-Provider-Confirmation": confirmation.confirmation }, "application/x-www-form-urlencoded", 30_000);
      } finally { requestBody = ""; }
      const result = parseCandidate(raw, candidate.organization_id, candidate.access_plane);
      if (result.provider_id !== candidate.provider_id || result.state !== "TESTED" || result.version !== candidate.version + 1 ||
        result.latest_test_id !== command.test_id || result.configuration_digest !== candidate.configuration_digest ||
        result.created_at !== candidate.created_at || !sameConfiguration(result.configuration, candidate.configuration)) throw new ProviderAPIError(503);
      return result;
    },
    async getSession(signal) { const session = parseBrowserSession(await exchange("/auth/session", signal)); if (session.roles.length !== 1 || session.roles[0] !== "organization-admin") throw new ProviderAPIError(403); return session; },
    async list(plane, organization, signal) { if (!id(organization) || !["ADMINISTRATION", "USER"].includes(plane)) throw new ProviderAPIError(503); return parseCandidateList(await exchange(`/admin/api/identity-providers?plane=${plane}`, signal), organization, plane); },
    async binding(plane, organization, signal) { if (!id(organization) || !["ADMINISTRATION", "USER"].includes(plane)) throw new ProviderAPIError(503); return parseBindingState(await exchange(`/admin/api/identity-provider-binding?plane=${plane}`, signal), organization, plane); },
    async runtimeStatus(input, signal) { const candidate = parseCandidate(structuredClone(input), input.organization_id, input.access_plane); return parseRuntimeCapabilityStatus(await exchange(`/admin/api/identity-provider-runtime/${candidate.provider_id}`, signal), candidate); },
    async prepareCreate(input, organization, signal) {
      if (!id(organization)) throw new ProviderAPIError(403);
      const command = buildCreateCommand(input);
      const draft = validateCreateDraft({ provider_id: command.provider_id, display_name: command.display_name,
        access_plane: command.access_plane, configuration: command.configuration });
      const csrf = parseCSRFCookie(cookieSource());
      const confirmation = parseConfirmation(await exchange("/admin/api/identity-providers/confirm/create", signal, "POST", JSON.stringify(command), { "X-CSRF-Token": csrf }));
      let bearer: string | undefined = confirmation.confirmation;
      return {
        expiresAt: confirmation.expires_at, draft,
        async execute(executeSignal) {
          if (bearer === undefined) throw new ProviderAPIError(409);
          try {
            const result = await exchange("/admin/api/identity-providers/execute/create", executeSignal, "POST", JSON.stringify(command), { "X-CSRF-Token": csrf, "X-Provider-Confirmation": bearer });
            const candidate = parseCreateResult(result, organization, draft);
            bearer = undefined;
            return candidate;
          } catch (error) {
            if (error instanceof ProviderAPIError && [400, 401, 403, 409].includes(error.status)) bearer = undefined;
            throw error;
          }
        },
        cancel() { bearer = undefined; },
      };
    },
  };
}
