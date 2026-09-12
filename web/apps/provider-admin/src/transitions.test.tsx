import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { buildTransitionCommand, createPrivateProviderRepository, ProviderAPIError, validateTransitionResult, type BindingState, type Candidate } from "./api";
import { createPreviewRepository, previewCandidates } from "./fixtures";
import { ProviderTransitionControls } from "./ProviderTransitionControls";

const candidate = () => structuredClone(previewCandidates[0]!);
const baseline = (): BindingState => ({ schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION", observed_at: new Date().toISOString(), binding_version: 0, current: { source: "INSTALLED_MANAGED_LOCAL", provider_id: "local-managed", provider_version: 1, identity_profile: "local_managed_v1" } });
function enabled() {
  const before = candidate(), at = new Date().toISOString();
  const active: Candidate = { ...before, state: "ACTIVE", version: 3, activated_at: at, updated_at: at };
  return { candidate: active, replayed: false, binding: { schema_version: "1.0.0", organization_id: before.organization_id, access_plane: before.access_plane, provider_id: before.provider_id, provider_version: 3, version: 1, previous_provider_id: "local-managed", previous_provider_version: 1, previous_source: "INSTALLED_MANAGED_LOCAL", activated_at: at, rollback_expires_at: new Date(Date.now() + 900000).toISOString() } };
}
it("derives commands from immutable candidate and binding snapshots", () => {
  const command = buildTransitionCommand("enable", candidate(), baseline());
  expect(command).toMatchObject({ provider_id: "corporate-oidc", expected_provider_version: 2, test_id: "preview-test", expected_current_provider_id: "local-managed", expected_current_provider_version: 1 });
  expect(command).not.toHaveProperty("organization_id");
  expect(() => buildTransitionCommand("enable", structuredClone(previewCandidates[1]!), baseline())).toThrow();
  expect(() => buildTransitionCommand("enable", candidate(), { ...baseline(), organization_id: "wrong-org" })).toThrow();
  expect(() => buildTransitionCommand("rollback", candidate(), baseline())).toThrow();
});
it("requires an exact transition result and rejects substituted output", () => {
  validateTransitionResult(enabled(), "enable", candidate(), baseline());
  for (const mutate of [
    (r: ReturnType<typeof enabled>) => { r.binding.organization_id = "wrong-org"; },
    (r: ReturnType<typeof enabled>) => { r.binding.previous_provider_id = "wrong-provider"; },
    (r: ReturnType<typeof enabled>) => { Object.assign(r.candidate, { state: "TESTED" }); },
    (r: ReturnType<typeof enabled>) => { Object.assign(r.candidate, { configuration_digest: `sha3-384:${"f".repeat(96)}` }); },
    (r: ReturnType<typeof enabled>) => { r.binding.version = 99; },
  ]) { const r = enabled(); mutate(r); expect(() => validateTransitionResult(r, "enable", candidate(), baseline())).toThrow(); }
});
it("validates external replacement and exact external restoration", () => {
  const before = { ...candidate(), access_plane: "USER" as const };
  const old = structuredClone(previewCandidates.find((item) => item.provider_id === "workforce-oidc")!);
  const at = new Date().toISOString(), later = new Date(Date.now() + 1000).toISOString(), expires = new Date(Date.now() + 900000).toISOString();
  const snapshot: BindingState = { ...baseline(), access_plane: "USER", binding_version: 7, current: { source: "EXTERNAL_CANDIDATE", provider_id: old.provider_id, provider_version: old.version, identity_profile: "oidc_v1" }, rollback: { source: "INSTALLED_MANAGED_LOCAL", provider_id: "local-managed", provider_version: 1, expires_at: expires, eligible: true } };
  const active: Candidate = { ...before, state: "ACTIVE", version: 3, activated_at: at, updated_at: at };
  const replacement = { candidate: active, replaced_candidate: { ...old, state: "DISABLED", version: 4, disabled_at: at, updated_at: at }, replayed: false, binding: { ...enabled().binding, access_plane: "USER", activated_at: at, version: 8, previous_provider_id: old.provider_id, previous_provider_version: 4, previous_source: "EXTERNAL_CANDIDATE" } };
  validateTransitionResult(replacement, "enable", before, snapshot);
  const restoreSnapshot: BindingState = { ...snapshot, binding_version: 8, current: { source: "EXTERNAL_CANDIDATE", provider_id: active.provider_id, provider_version: 3, identity_profile: "oidc_v1" }, rollback: { source: "EXTERNAL_CANDIDATE", provider_id: old.provider_id, provider_version: 4, eligible: true, expires_at: expires } };
  const restoration = { candidate: { ...active, state: "DISABLED", version: 4, disabled_at: later, updated_at: later }, restored_candidate: { ...old, version: 5, activated_at: later, updated_at: later }, replayed: false, binding: { ...replacement.binding, provider_id: old.provider_id, provider_version: 5, version: 9, previous_provider_id: active.provider_id, previous_provider_version: 4, activated_at: later } };
  validateTransitionResult(restoration, "rollback", active, restoreSnapshot);
  restoration.restored_candidate.provider_id = "wrong-provider";
  expect(() => validateTransitionResult(restoration, "rollback", active, restoreSnapshot)).toThrow();
});
it("retains only the exact confirmation for uncertain retry and destroys it after denial", async () => {
  const token = "C".repeat(43);
  const fetcher = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(JSON.stringify({ schema_version: "1.0.0", confirmation: token, expires_at: new Date(Date.now() + 300000).toISOString() }), { headers: { "Content-Type": "application/json" } }))
    .mockResolvedValueOnce(new Response("", { status: 503 }))
    .mockResolvedValueOnce(new Response("", { status: 403 }));
  const repo = createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${"S".repeat(43)}`);
  const prepared = await repo.prepareTransition!("enable", candidate(), baseline(), new AbortController().signal);
  await expect(prepared.execute(new AbortController().signal)).rejects.toMatchObject({ status: 503 });
  await expect(prepared.execute(new AbortController().signal)).rejects.toMatchObject({ status: 403 });
  await expect(prepared.execute(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  expect(fetcher).toHaveBeenCalledTimes(3);
  expect(fetcher.mock.calls[1]![1]!.body).toBe(fetcher.mock.calls[2]![1]!.body);
  expect(String(fetcher.mock.calls[1]![1]!.body)).not.toContain(token);
});
it("requires confirmation before execution and handles access loss without false success", async () => {
  const execute = vi.fn().mockRejectedValue(new ProviderAPIError(403));
  const cancelled = vi.fn(), lost = vi.fn(), changed = vi.fn();
  const repo = { ...createPreviewRepository(), mode: "same-origin" as const, prepareTransition: vi.fn().mockResolvedValue({ expiresAt: new Date(Date.now() + 300000).toISOString(), execute, cancel: cancelled }) };
  render(<ProviderTransitionControls candidate={candidate()} binding={baseline()} repository={repo} onChanged={changed} onAccessLost={lost} onConflict={vi.fn()} />);
  const review = screen.getByRole("button", { name: "Review enablement" });
  await waitFor(() => expect(review).toBeEnabled()); fireEvent.click(review);
  const confirm = await screen.findByRole("button", { name: "Confirm enable provider" });
  expect(execute).not.toHaveBeenCalled();
  expect(screen.getByRole("region", { name: "Provider change confirmation" })).toHaveTextContent("administrator session may end");
  fireEvent.click(confirm);
  await waitFor(() => expect(lost).toHaveBeenCalledTimes(1));
  expect(changed).not.toHaveBeenCalled(); expect(cancelled).toHaveBeenCalled();
});
it("does not execute an expired confirmation", async () => {
  const execute = vi.fn(), cancel = vi.fn();
  const repo = { ...createPreviewRepository(), prepareTransition: vi.fn().mockResolvedValue({ expiresAt: new Date(Date.now() - 1000).toISOString(), execute, cancel }) };
  render(<ProviderTransitionControls candidate={candidate()} binding={baseline()} repository={repo} onChanged={vi.fn()} onAccessLost={vi.fn()} onConflict={vi.fn()} />);
  const review = screen.getByRole("button", { name: "Review enablement" });
  await waitFor(() => expect(review).toBeEnabled()); fireEvent.click(review);
  expect(await screen.findByRole("button", { name: "Confirm enable provider" })).toBeDisabled();
  expect(execute).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel change" }));
  expect(cancel).toHaveBeenCalled();
});

it("shows unavailable runtime and never prepares enablement", async () => {
  const repo = { ...createPreviewRepository(), mode: "same-origin" as const,
    runtimeStatus: vi.fn().mockResolvedValue({ schema_version: "1.0.0", organization_id: "preview-organization",
      provider_id: "corporate-oidc", provider_version: 2, access_plane: "ADMINISTRATION", identity_profile: "oidc_v1",
      runtime_profile: "oidc-login-session-v1", availability: "UNAVAILABLE", checked_at: new Date().toISOString() }),
    prepareTransition: vi.fn() };
  render(<ProviderTransitionControls candidate={candidate()} binding={baseline()} repository={repo} onChanged={vi.fn()} onAccessLost={vi.fn()} onConflict={vi.fn()} />);
  expect(await screen.findByText(/exact provider version cannot be enabled/i)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Review enablement" })).toBeDisabled();
  expect(repo.prepareTransition).not.toHaveBeenCalled();
});

it("blocks external rollback when the exact previous runtime is unavailable", async () => {
  const at = new Date().toISOString(), current = { ...candidate(), state: "ACTIVE" as const, version: 3, activated_at: at, updated_at: at };
  const previous = { ...structuredClone(previewCandidates.find((item) => item.provider_id === "workforce-oidc")!), access_plane: "ADMINISTRATION" as const,
    state: "DISABLED" as const, version: 4, activated_at: at, disabled_at: at, updated_at: at };
  const binding: BindingState = { ...baseline(), binding_version: 8,
    current: { source: "EXTERNAL_CANDIDATE", provider_id: current.provider_id, provider_version: current.version, identity_profile: "oidc_v1" },
    rollback: { source: "EXTERNAL_CANDIDATE", provider_id: previous.provider_id, provider_version: previous.version, eligible: true, expires_at: new Date(Date.now() + 300_000).toISOString() } };
  const runtimeStatus = vi.fn().mockImplementation(async (input: Candidate) => ({ schema_version: "1.0.0", organization_id: input.organization_id,
    provider_id: input.provider_id, provider_version: input.version, access_plane: input.access_plane, identity_profile: input.configuration.identity_profile,
    runtime_profile: "oidc-login-session-v1", availability: input.provider_id === previous.provider_id ? "UNAVAILABLE" : "AVAILABLE",
    checked_at: at, ...(input.provider_id === previous.provider_id ? {} : { observed_at: at, valid_until: new Date(Date.now() + 60_000).toISOString() }) }));
  const repo = { ...createPreviewRepository(), mode: "same-origin" as const, runtimeStatus, prepareTransition: vi.fn() };
  render(<ProviderTransitionControls candidate={current} rollbackCandidate={previous} binding={binding} repository={repo} onChanged={vi.fn()} onAccessLost={vi.fn()} onConflict={vi.fn()} />);
  expect(await screen.findByText(/Rollback target runtime: Unavailable/i)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Review rollback" })).toBeDisabled();
  expect(repo.prepareTransition).not.toHaveBeenCalled();
});
