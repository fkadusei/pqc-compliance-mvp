import { describe, expect, it, vi } from "vitest";
import { buildCreateCommand, createPrivateProviderRepository, parseBindingState, parseCandidateList, parseCSRFCookie, parseRuntimeCapabilityStatus, validateBindingCandidates, validateCreateDraft, type CreateDraft } from "./api";
import { createPreviewRepository, previewCandidates } from "./fixtures";

const list = () => ({ schema_version: "1.0.0", candidates: [structuredClone(previewCandidates[0])] });
it("starts a provider test with exact candidate version and rejects unsafe navigation", async () => {
  const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response(JSON.stringify({ authorization_url: "https://identity.example.test/authorize?state=example" }), { headers: { "Content-Type": "application/json" } }))
    .mockResolvedValueOnce(new Response(JSON.stringify({ authorization_url: "javascript:alert(1)" }), { headers: { "Content-Type": "application/json" } }));
  const repository = createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${"S".repeat(43)}`);
  const candidate = structuredClone(previewCandidates[0]!);
  expect(await repository.startTest!(candidate, new AbortController().signal)).toMatch(/^https:/u);
  const call = fetcher.mock.calls[0]!;
  expect(call[0]).toBe("https://admin.example.test/admin/api/identity-providers/test/start");
  const body = JSON.parse(String(call[1]!.body));
  expect(body).toMatchObject({ provider_id: candidate.provider_id, expected_provider_version: candidate.version });
  expect(Object.keys(body).sort()).toEqual(["expected_provider_version", "provider_id", "request_id", "schema_version", "test_id"]);
  await expect(repository.startTest!(candidate, new AbortController().signal)).rejects.toMatchObject({ status: 503 });
});
it("accepts only exact inactive LDAP configuration and never starts the federated test route", async () => {
  const ldap = structuredClone(previewCandidates.find((candidate) => candidate.provider_id === "corporate-ldap")!);
  expect(parseCandidateList({ schema_version: "1.0.0", candidates: [ldap] }, "preview-organization", "ADMINISTRATION")).toHaveLength(1);
  const fetcher = vi.fn<typeof fetch>();
  const repository = createPrivateProviderRepository("https://admin.example.test", fetcher);
  await expect(repository.startTest!(ldap, new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  expect(fetcher).not.toHaveBeenCalled();
  for (const mutate of [
    (value: typeof ldap) => { Object.assign(value.configuration, { authority_url: "https://unexpected.example" }); },
    (value: typeof ldap) => { Object.assign(value.configuration, { external_group_id: "mutable-group-name" }); },
    (value: typeof ldap) => { Object.assign(value.configuration, { credential_reference: "trust:wrong-kind:v1" }); },
    (value: typeof ldap) => { Object.assign(value.configuration.directory!, { endpoint: "ldap://ldap.example.test:389" }); },
    (value: typeof ldap) => { Object.assign(value.configuration.directory!, { endpoint: `ldaps://${"a".repeat(2050)}:636` }); },
    (value: typeof ldap) => { Object.assign(value.configuration.directory!, { server_name: "127.0.0.1", endpoint: "ldaps://127.0.0.1:636" }); },
    (value: typeof ldap) => { Object.assign(value.configuration.directory!, { tls_profile: "tenant-selected" }); },
    (value: typeof ldap) => { Object.assign(value.configuration, { external_group_id: "00000000-0000-0000-0000-000000000000" }); },
    (value: typeof ldap) => { Object.assign(value.configuration, { identity_profile: "active_directory_v1" }); },
  ]) {
    const value = structuredClone(ldap); mutate(value);
    expect(() => parseCandidateList({ schema_version: "1.0.0", candidates: [value] }, "preview-organization", "ADMINISTRATION")).toThrow();
  }
});
it("uses a one-use confirmation and form body for the private LDAP test", async () => {
  const candidate = structuredClone(previewCandidates.find((value) => value.provider_id === "corporate-ldap")!);
  const confirmation = "C".repeat(43); let command: Record<string, unknown> = {};
  const fetcher = vi.fn<typeof fetch>().mockImplementation(async (_input, init) => {
    if (fetcher.mock.calls.length === 1) {
      command = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({ schema_version: "1.0.0", confirmation, expires_at: "2026-09-08T20:05:00Z" }), { headers: { "Content-Type": "application/json" } });
    }
    const tested = { ...candidate, state: "TESTED", version: 2, latest_test_id: command.test_id, updated_at: "2026-09-08T20:01:00Z" };
    return new Response(JSON.stringify(tested), { headers: { "Content-Type": "application/json" } });
  });
  const repository = createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${"S".repeat(43)}`);
  const tested = await repository.testDirectory!(candidate, "alice", "wire-only-canary", new AbortController().signal);
  expect(tested.state).toBe("TESTED");
  expect(fetcher).toHaveBeenCalledTimes(2);
  expect(fetcher.mock.calls[0]![0]).toBe("https://admin.example.test/admin/api/identity-providers/confirm/test");
  const second = fetcher.mock.calls[1]!;
  expect(second[0]).toBe("https://admin.example.test/admin/api/identity-providers/test/directory");
  expect(second[1]?.headers).toMatchObject({ "Content-Type": "application/x-www-form-urlencoded", "X-Provider-Confirmation": confirmation });
  expect(String(second[1]?.body)).toContain("password=wire-only-canary");
  expect(String(fetcher.mock.calls[0]![1]?.body)).not.toContain("wire-only-canary");
});
describe("private provider reader", () => {
  it("rejects malformed, substituted and unbounded records", () => {
    expect(parseCandidateList(list(), "preview-organization", "ADMINISTRATION")).toHaveLength(1);
    for (const mutation of [
      (value: ReturnType<typeof list>) => Object.assign(value, { unexpected: true }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!, { organization_id: "wrong-org" }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!, { state: "GREEN" }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!, { activated_at: "2026-09-01T10:01:00Z" }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!.configuration, { identity_profile: ["oidc_v1"] }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!.configuration, { assurance_policy: "high_assurance", mfa_profile: "none" }),
      (value: ReturnType<typeof list>) => Object.assign(value.candidates[0]!.configuration, { credential_reference: "-----BEGIN PRIVATE KEY-----" }),
      (value: ReturnType<typeof list>) => { value.candidates.push(value.candidates[0]!); },
      (value: ReturnType<typeof list>) => { value.candidates = Array.from({ length: 65 }, () => value.candidates[0]); },
    ]) { const value = list(); mutation(value); expect(() => parseCandidateList(value, "preview-organization", "ADMINISTRATION")).toThrow(); }
    expect(() => parseCandidateList(list(), "preview-organization", "USER")).toThrow();
  });
  it("uses fixed same-origin reads, bounded responses and no redirects", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify(list()), { headers: { "Content-Type": "application/json" } }));
    const repository = createPrivateProviderRepository("https://admin.example.test", fetcher);
    expect(await repository.list("ADMINISTRATION", "preview-organization", new AbortController().signal)).toHaveLength(1);
    expect(fetcher).toHaveBeenCalledWith("https://admin.example.test/admin/api/identity-providers?plane=ADMINISTRATION", expect.objectContaining({ method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error" }));
    const huge = vi.fn<typeof fetch>().mockResolvedValue(new Response(" ".repeat(2 * 1024 * 1024 + 1), { headers: { "Content-Type": "application/json" } }));
    await expect(createPrivateProviderRepository("https://admin.example.test", huge).list("USER", "preview-organization", new AbortController().signal)).rejects.toThrow();
  });
  it("accepts only exact server-authored binding state", () => {
    const binding = { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION", observed_at: "2026-09-07T12:00:00Z", binding_version: 4,
      current: { source: "EXTERNAL_CANDIDATE", provider_id: "corporate-oidc", provider_version: 3, identity_profile: "oidc_v1" },
      rollback: { provider_id: "local-managed", provider_version: 1, source: "INSTALLED_MANAGED_LOCAL", expires_at: "2026-09-07T12:05:00Z", eligible: true } };
    expect(parseBindingState(binding, "preview-organization", "ADMINISTRATION").binding_version).toBe(4);
    for (const mutate of [
      (value: typeof binding) => { value.organization_id = "wrong-org"; },
      (value: typeof binding) => { value.current.provider_version = 0; },
      (value: typeof binding) => { value.current.source = "INSTALLED_MANAGED_LOCAL"; },
      (value: typeof binding) => { value.rollback.provider_id = value.current.provider_id; },
      (value: typeof binding) => { value.rollback.expires_at = value.observed_at; },
    ]) { const value = structuredClone(binding); mutate(value); expect(() => parseBindingState(value, "preview-organization", "ADMINISTRATION")).toThrow(); }
    const candidates = [structuredClone(previewCandidates[0]!)]; Object.assign(candidates[0]!, { state: "ACTIVE", version: 3, activated_at: "2026-09-01T10:05:00Z" });
    expect(() => validateBindingCandidates(parseBindingState(binding, "preview-organization", "ADMINISTRATION"), candidates)).not.toThrow();
    Object.assign(candidates[0]!, { version: 4 });
    expect(() => validateBindingCandidates(parseBindingState(binding, "preview-organization", "ADMINISTRATION"), candidates)).toThrow();
  });
  it("reads binding state from its fixed private path", async () => {
    const body = { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION", observed_at: "2026-09-07T12:00:00Z", binding_version: 0,
      current: { source: "INSTALLED_MANAGED_LOCAL", provider_id: "local-managed", provider_version: 1, identity_profile: "local_managed_v1" } };
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } }));
    const state = await createPrivateProviderRepository("https://admin.example.test", fetcher).binding("ADMINISTRATION", "preview-organization", new AbortController().signal);
    expect(state.current.provider_id).toBe("local-managed");
    expect(fetcher).toHaveBeenCalledWith("https://admin.example.test/admin/api/identity-provider-binding?plane=ADMINISTRATION", expect.objectContaining({ method: "GET", credentials: "same-origin", redirect: "error" }));
  });
  it("accepts only minimized exact candidate-bound runtime status", async () => {
    const candidate = structuredClone(previewCandidates[0]!);
    const status = { schema_version: "1.0.0", organization_id: candidate.organization_id, provider_id: candidate.provider_id,
      provider_version: candidate.version, access_plane: candidate.access_plane, identity_profile: candidate.configuration.identity_profile,
      runtime_profile: "oidc-login-session-v1", availability: "AVAILABLE", checked_at: "2026-09-12T14:00:00Z",
      observed_at: "2026-09-12T14:00:00Z", valid_until: "2026-09-12T14:01:00Z" };
    expect(parseRuntimeCapabilityStatus(status, candidate).availability).toBe("AVAILABLE");
    for (const mutate of [
      (value: typeof status) => { value.organization_id = "other-org"; },
      (value: typeof status) => { value.provider_version++; },
      (value: typeof status) => { value.runtime_profile = "directory-login-session-v1"; },
      (value: typeof status) => { value.valid_until = value.checked_at; },
      (value: typeof status) => { Object.assign(value, { source_id: "must-not-cross-api" }); },
    ]) { const value = structuredClone(status); mutate(value); expect(() => parseRuntimeCapabilityStatus(value, candidate)).toThrow(); }
    const unavailable = { ...status, availability: "UNAVAILABLE" }; delete (unavailable as Partial<typeof status>).observed_at; delete (unavailable as Partial<typeof status>).valid_until;
    expect(parseRuntimeCapabilityStatus(unavailable, candidate).availability).toBe("UNAVAILABLE");
    expect(() => parseRuntimeCapabilityStatus({ ...unavailable, observed_at: status.observed_at }, candidate)).toThrow();
  });
  it("reads runtime status from its fixed private candidate path", async () => {
    const candidate = structuredClone(previewCandidates[0]!);
    const body = { schema_version: "1.0.0", organization_id: candidate.organization_id, provider_id: candidate.provider_id,
      provider_version: candidate.version, access_plane: candidate.access_plane, identity_profile: candidate.configuration.identity_profile,
      runtime_profile: "oidc-login-session-v1", availability: "UNAVAILABLE", checked_at: "2026-09-12T14:00:00Z" };
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } }));
    const status = await createPrivateProviderRepository("https://admin.example.test", fetcher).runtimeStatus(candidate, new AbortController().signal);
    expect(status.availability).toBe("UNAVAILABLE");
    expect(fetcher).toHaveBeenCalledWith("https://admin.example.test/admin/api/identity-provider-runtime/corporate-oidc", expect.objectContaining({ method: "GET", credentials: "same-origin", redirect: "error" }));
  });
  it("never falls back to fixtures or accepts ordinary-user sessions", async () => {
    const session = await createPreviewRepository().getSession(new AbortController().signal);
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify({ ...session, roles: ["security-analyst"] }), { headers: { "Content-Type": "application/json" } }));
    await expect(createPrivateProviderRepository("https://admin.example.test", fetcher).getSession(new AbortController().signal)).rejects.toMatchObject({ status: 403 });
    await expect(createPrivateProviderRepository("http://admin.example.test", fetcher).getSession(new AbortController().signal)).rejects.toMatchObject({ status: 503 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});

describe("private provider create preparation", () => {
  const draft = (): CreateDraft => ({ provider_id: "new-oidc", display_name: "New identity", access_plane: "ADMINISTRATION", configuration: structuredClone(previewCandidates[0]!.configuration) });
  it("builds a product request ID and rejects secret/reference confusion", () => {
    const command = buildCreateCommand(draft(), () => "123e4567-e89b-42d3-a456-426614174000");
    expect(command.request_id).toBe("provider-create-123e4567-e89b-42d3-a456-426614174000");
    expect(() => buildCreateCommand(draft(), () => "predictable-counter")).toThrow();
    for (const mutation of [
      (value: CreateDraft) => { Object.assign(value.configuration, { public_trust_reference: "raw-token-shaped-value" }); },
      (value: CreateDraft) => { Object.assign(value.configuration, { credential_reference: "client-secret-body" }); },
      (value: CreateDraft) => { Object.assign(value, { provider_id: "local-managed" }); },
      (value: CreateDraft) => { Object.assign(value.configuration, { required_amr: ["pwd", "pwd"] }); },
    ]) { const value = draft(); mutation(value); expect(() => validateCreateDraft(value)).toThrow(); }
  });
  it("requires one canonical CSRF cookie", () => {
    const value = "A".repeat(43);
    expect(parseCSRFCookie(`other=x; __Host-pqcscan-csrf=${value}`)).toBe(value);
    expect(() => parseCSRFCookie("")).toThrow();
    expect(() => parseCSRFCookie(`__Host-pqcscan-csrf=${value}; __Host-pqcscan-csrf=${value}`)).toThrow();
  });
  it("keeps the confirmation out of the body and executes the exact create", async () => {
    const token = "C".repeat(43); const value = draft(); let call = 0;
    const fetcher = vi.fn<typeof fetch>().mockImplementation(async (_input, init) => {
      call++;
      if (call === 1) return new Response(JSON.stringify({ schema_version: "1.0.0", confirmation: token, expires_at: "2026-09-07T13:05:00Z" }), { headers: { "Content-Type": "application/json" } });
      const command = JSON.parse(String(init?.body)) as { configuration: CreateDraft["configuration"] };
      return new Response(JSON.stringify({ candidate: { schema_version: "1.0.0", organization_id: "preview-organization", provider_id: value.provider_id, display_name: value.display_name,
        access_plane: value.access_plane, state: "DRAFT", version: 1, configuration_digest: `sha3-384:${"a".repeat(96)}`, configuration: command.configuration,
        created_at: "2026-09-07T13:00:00Z", updated_at: "2026-09-07T13:00:00Z" }, replayed: false }), { headers: { "Content-Type": "application/json" } });
    });
    const repository = createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${"S".repeat(43)}`);
    const prepared = await repository.prepareCreate(value, "preview-organization", new AbortController().signal);
    expect(prepared.draft).toEqual(value);
    const candidate = await prepared.execute(new AbortController().signal);
    expect(candidate.provider_id).toBe(value.provider_id);
    const first = fetcher.mock.calls[0]!; const second = fetcher.mock.calls[1]!;
    expect(first[0]).toBe("https://admin.example.test/admin/api/identity-providers/confirm/create");
    expect(second[0]).toBe("https://admin.example.test/admin/api/identity-providers/execute/create");
    expect(JSON.stringify(second[1]?.body)).not.toContain(token);
    expect(second[1]?.headers).toMatchObject({ "X-Provider-Confirmation": token, "X-CSRF-Token": "S".repeat(43) });
    expect(second[1]?.headers).not.toHaveProperty("Authorization");
    await expect(prepared.execute(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  });
  it("cancels an unused confirmation without executing", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify({ schema_version: "1.0.0", confirmation: "C".repeat(43), expires_at: "2026-09-07T13:05:00Z" }), { headers: { "Content-Type": "application/json" } }));
    const prepared = await createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${"S".repeat(43)}`).prepareCreate(draft(), "preview-organization", new AbortController().signal);
    prepared.cancel();
    await expect(prepared.execute(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});
