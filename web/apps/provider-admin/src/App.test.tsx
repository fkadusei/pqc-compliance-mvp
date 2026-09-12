import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { ProviderAdminApp } from "./App";
import { createPreviewRepository } from "./fixtures";
import { ProviderAPIError, type ProviderRepository } from "./api";

it("clears administrator metadata after an administration-plane change without automatic login fallback", async () => {
  const fixture = createPreviewRepository();
  const getSession = vi.fn(fixture.getSession);
  const execute = vi.fn().mockResolvedValue(undefined);
  render(<ProviderAdminApp repository={{ ...fixture, mode: "same-origin", getSession, prepareTransition: vi.fn().mockResolvedValue({ expiresAt: new Date(Date.now() + 300000).toISOString(), execute, cancel: vi.fn() }) }} />);
  fireEvent.click(await screen.findByRole("button", { name: /Corporate identity/ }));
  const review = screen.getByRole("button", { name: "Review enablement" });
  await waitFor(() => expect(review).toBeEnabled()); fireEvent.click(review);
  fireEvent.click(await screen.findByRole("button", { name: "Confirm enable provider" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Sign-in or access required"));
  expect(screen.queryByText("https://identity.example.test")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Corporate identity/ })).not.toBeInTheDocument();
  expect(getSession).toHaveBeenCalledTimes(1);
});

it("labels synthetic data, inspects safe metadata and separates access planes", async () => {
  render(<ProviderAdminApp repository={createPreviewRepository()} />);
  expect(screen.getByText(/Synthetic preview/)).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: /Corporate identity/ }));
  expect(await screen.findByText(/Deployment runtime: Available/i)).toBeInTheDocument();
  expect(screen.getByText("https://identity.example.test")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /identity.example/ })).not.toBeInTheDocument();
  expect(screen.getByText("Production provider connectivity remains separate")).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Provider change policy" })).toHaveTextContent("Minimum authentication AAL1");
  expect(screen.getByRole("region", { name: "Current authentication binding" })).toHaveTextContent("Managed local");
  expect(screen.getByRole("region", { name: "Current authentication binding" })).toHaveTextContent("provider version 1 · binding version 0");
  fireEvent.change(screen.getByLabelText("Access plane"), { target: { value: "USER" } });
  expect(await screen.findByRole("button", { name: /Workforce identity/ })).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Current authentication binding" })).toHaveTextContent("Workforce identity");
  expect(screen.getByRole("region", { name: "Current authentication binding" })).toHaveTextContent("Rollback eligible at snapshot");
  expect(screen.queryByRole("button", { name: /Corporate identity/ })).not.toBeInTheDocument();
  expect(screen.queryByText("https://identity.example.test")).not.toBeInTheDocument();
});
it("does not fetch providers for an ordinary user", async () => {
  const fixture = createPreviewRepository(); const session = await fixture.getSession(new AbortController().signal); const list = vi.fn<ProviderRepository["list"]>();
  render(<ProviderAdminApp repository={{ ...fixture, mode: "same-origin", async getSession() { return { ...session, roles: ["security-analyst"] }; }, list }} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Sign-in or access required");
  expect(list).not.toHaveBeenCalled();
});
it("clears previous records when a refresh fails", async () => {
  const fixture = createPreviewRepository(); const list = vi.fn<ProviderRepository["list"]>().mockImplementationOnce(fixture.list).mockRejectedValue(new ProviderAPIError(503));
  render(<ProviderAdminApp repository={{ ...fixture, list }} />);
  await screen.findByRole("button", { name: /Corporate identity/ });
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Provider list unavailable"));
  expect(screen.queryByText("Corporate identity")).not.toBeInTheDocument();
});

it("removes provider metadata when the session expires", async () => {
  vi.useFakeTimers();
  try {
    const fixture = createPreviewRepository(); const session = await fixture.getSession(new AbortController().signal);
    const expires = new Date(Date.now() + 5_000).toISOString();
    render(<ProviderAdminApp repository={{ ...fixture, async getSession() { return { ...session, expires_at: expires }; } }} />);
    await act(async () => { await Promise.resolve(); });
    expect(screen.getByRole("button", { name: /Corporate identity/ })).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(5_001); });
    expect(screen.getByRole("alert")).toHaveTextContent("Sign-in or access required");
    expect(screen.queryByText("Corporate identity")).not.toBeInTheDocument();
  } finally { vi.useRealTimers(); }
});

it("ignores a late response from an abandoned access plane", async () => {
  const fixture = createPreviewRepository();
  let complete: ((value: Awaited<ReturnType<ProviderRepository["list"]>>) => void) | undefined;
  const list = vi.fn<ProviderRepository["list"]>().mockImplementation((plane, org, signal) => plane === "ADMINISTRATION" ? new Promise((resolve) => { complete = resolve; }) : fixture.list(plane, org, signal));
  render(<ProviderAdminApp repository={{ ...fixture, list }} />);
  await waitFor(() => expect(complete).toBeDefined());
  fireEvent.change(screen.getByLabelText("Access plane"), { target: { value: "USER" } });
  await screen.findByRole("button", { name: /Workforce identity/ });
  const old = await fixture.list("ADMINISTRATION", "preview-organization", new AbortController().signal);
  await act(async () => { complete?.(old); });
  expect(screen.queryByText("Corporate identity")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Workforce identity/ })).toBeInTheDocument();
});

it("reviews and creates only an inactive synthetic candidate", async () => {
  render(<ProviderAdminApp repository={createPreviewRepository()} />);
  const addProvider = await screen.findByRole("button", { name: "Add provider candidate" });
  await waitFor(() => expect(addProvider).toBeEnabled());
  fireEvent.click(addProvider);
  expect(screen.queryByLabelText(/secret|password|private key/i)).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "New enterprise identity" } });
  fireEvent.change(screen.getByLabelText(/^Provider ID/), { target: { value: "new-enterprise-oidc" } });
  fireEvent.change(screen.getByLabelText("Issuer or broker authority URL"), { target: { value: "https://login.enterprise.example" } });
  fireEvent.change(screen.getByLabelText("Relying party / client ID"), { target: { value: "pqcscan-admin" } });
  fireEvent.change(screen.getByLabelText("Callback URL"), { target: { value: "https://admin.enterprise.example/auth/callback" } });
  fireEvent.change(screen.getByLabelText(/^Stable external group ID/), { target: { value: "enterprise-admin-object-001" } });
  fireEvent.change(screen.getByLabelText("Required ACR"), { target: { value: "urn:enterprise:baseline" } });
  fireEvent.change(screen.getByLabelText(/^Public trust reference/), { target: { value: "trust:enterprise-oidc:v1" } });
  fireEvent.click(screen.getByRole("button", { name: "Review candidate" }));
  const review = await screen.findByRole("region", { name: "Create candidate confirmation" });
  expect(review).toHaveTextContent("New enterprise identity");
  expect(review).toHaveTextContent("will be created as a DRAFT");
  expect(review).toHaveTextContent("confirmation value stays in memory");
  fireEvent.click(screen.getByRole("button", { name: "Create inactive candidate" }));
  expect(await screen.findByRole("status")).toHaveTextContent("was created as an inactive DRAFT candidate");
  expect(await screen.findByRole("button", { name: /New enterprise identity/ })).toHaveTextContent("DRAFT");
});

it("offers LDAP configuration while keeping Active Directory unavailable", async () => {
  render(<ProviderAdminApp repository={createPreviewRepository()} />);
  const addProvider = await screen.findByRole("button", { name: "Add provider candidate" });
  await waitFor(() => expect(addProvider).toBeEnabled());
  fireEvent.click(addProvider);
  const protocol = screen.getByLabelText("Protocol");
  expect(screen.getByRole("option", { name: /Active Directory/ })).toBeDisabled();
  fireEvent.change(protocol, { target: { value: "ldap_v1" } });
  await screen.findByLabelText(/^Directory endpoint/);
  expect(screen.queryByLabelText("Issuer or broker authority URL")).not.toBeInTheDocument();
  expect(screen.getByText(/bind password never enters this form/i)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "New corporate LDAP" } });
  fireEvent.change(screen.getByLabelText(/^Provider ID/), { target: { value: "new-corporate-ldap" } });
  fireEvent.change(screen.getByLabelText(/^Directory endpoint/), { target: { value: "ldaps://ldap.example.test:636" } });
  fireEvent.change(screen.getByLabelText("Certificate server name"), { target: { value: "ldap.example.test" } });
  fireEvent.change(screen.getByLabelText("Base DN"), { target: { value: "dc=example,dc=test" } });
  fireEvent.change(screen.getByLabelText(/^Stable LDAP group entryUUID/), { target: { value: "550e8400-e29b-41d4-a716-446655440000" } });
  fireEvent.change(screen.getByLabelText(/^Public trust reference/), { target: { value: "trust:new-ldap:v1" } });
  fireEvent.change(screen.getByLabelText(/^Service credential custody reference/), { target: { value: "custody:new-ldap:v1" } });
  fireEvent.click(screen.getByRole("button", { name: "Review candidate" }));
  const review = await screen.findByRole("region", { name: "Create candidate confirmation" });
  expect(review).toHaveTextContent("ldaps://ldap.example.test:636");
  fireEvent.click(screen.getByRole("button", { name: "Create inactive candidate" }));
  expect(await screen.findByRole("button", { name: /New corporate LDAP/ })).toHaveTextContent("DRAFT");
});

it("runs the synthetic LDAP test through a password-only authentication form", async () => {
  render(<ProviderAdminApp repository={createPreviewRepository()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Corporate LDAP/ }));
  const password = screen.getByLabelText("Directory password") as HTMLInputElement;
  expect(password).toHaveAttribute("autocomplete", "off");
  expect(screen.getByLabelText("Directory username")).toHaveAttribute("autocomplete", "off");
  fireEvent.change(screen.getByLabelText("Directory username"), { target: { value: "alice" } });
  fireEvent.change(password, { target: { value: "one-time-preview-password" } });
  fireEvent.click(screen.getByRole("button", { name: "Test LDAP connection" }));
  await waitFor(() => expect(password.value).toBe(""));
  expect(await screen.findByRole("status")).toHaveTextContent("passed its one-time LDAP test and remains inactive");
  fireEvent.click(await screen.findByRole("button", { name: /Corporate LDAP/ }));
  expect(screen.getByRole("button", { name: /Corporate LDAP/ })).toHaveTextContent("TESTED");
  expect(screen.getByRole("button", { name: "Review enablement" })).toBeDisabled();
  expect(await screen.findByText(/exact provider version cannot be enabled/i)).toBeInTheDocument();
});
