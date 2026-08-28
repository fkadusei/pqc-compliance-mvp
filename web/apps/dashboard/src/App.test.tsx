import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { DashboardRepository } from "@pqcscan/api-client";
import { createFixtureDashboardRepository, type FixtureScenario } from "@pqcscan/test-fixtures";
import { App } from "./App";

function renderApp(scenario: FixtureScenario = "ready", route = "/", repository?: DashboardRepository) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[route]}><App repository={repository ?? createFixtureDashboardRepository({ scenario })} /></MemoryRouter></QueryClientProvider>);
}

describe("PQCScan authenticated read experience", () => {
  it("renders the synthetic portfolio without hiding no-evidence or provenance", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
    expect(screen.getByText("Synthetic organization")).toBeVisible();
    expect(screen.getAllByText("No evidence").length).toBeGreaterThan(0);
    expect(screen.getByText("Native signed scans")).toBeVisible();
    expect(screen.getAllByText("Imported evidence").length).toBeGreaterThan(0);
    expect(screen.getByText("Legacy Signing Gateway")).toBeVisible();
    expect(screen.getByText("Never treated as GREEN")).toBeVisible();
  });

  it("keeps PQC, classical and standards dimensions explicit", async () => {
    renderApp();
    const table = await screen.findByRole("table", { name: /governed cryptographic assets/i });
    expect(table).toHaveTextContent("PQC");
    expect(table).toHaveTextContent("Classical");
    expect(table).toHaveTextContent("Standards");
    expect(table).toHaveTextContent("Imported evidence");
    expect(screen.getAllByLabelText("No evidence available")).toHaveLength(3);
  });

  it("cycles through dark, light and explicit high-contrast themes without persistence", async () => {
    const user = userEvent.setup();
    const { container } = renderApp();
    await screen.findByRole("heading", { name: "Cryptographic posture" });
    const app = container.querySelector("[data-theme]");
    expect(app).toHaveAttribute("data-theme", "dark");
    await user.click(screen.getByRole("button", { name: "Switch to Light theme" }));
    expect(app).toHaveAttribute("data-theme", "light");
    await user.click(screen.getByRole("button", { name: "Switch to High contrast theme" }));
    expect(app).toHaveAttribute("data-theme", "contrast");
    await user.click(screen.getByRole("button", { name: "Switch to Dark theme" }));
    expect(app).toHaveAttribute("data-theme", "dark");
  });

  it("keeps wide evidence tables keyboard-scrollable and loads bounded continuation", async () => {
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "Cryptographic posture" });
    expect(screen.getByRole("region", { name: "Scrollable governed asset table" })).toHaveAttribute("tabindex", "0");
    await user.click(screen.getByRole("button", { name: "Load next page" }));
    expect(await screen.findByText("Customer Portal")).toBeVisible();
    expect(screen.getByText(/7 loaded across 2 bounded pages/)).toBeVisible();
  });

  it("navigates to bounded asset detail with ownership, posture and coverage", async () => {
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("link", { name: "Payments API" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Payments API" })).toBeVisible();
    expect(screen.getByText("payments-api@example.test")).toBeVisible();
    expect(screen.getByText("Not directory verified")).toBeVisible();
    expect(screen.getByText("Business criticality")).toBeVisible();
    expect(screen.getByText("AES")).toBeVisible();
    expect(screen.getByText("RSA")).toBeVisible();
    expect(screen.getByText("SHA-256")).toBeVisible();
    expect(screen.getByText(/Key size: 2,048 bits, 3,072 bits/)).toBeVisible();
    expect(screen.getByText(/Estimated strength: 112 bits, 128 bits/)).toBeVisible();
    expect(screen.getByRole("table", { name: "Cryptographic algorithms and typed parameters from the latest authorized evidence" })).toBeVisible();
    expect(screen.getByRole("region", { name: "Scrollable cryptographic algorithm table" })).toHaveAttribute("tabindex", "0");
    expect(screen.getByRole("progressbar", { name: "Files analyzed" })).toHaveAttribute("value", "120");
    expect(screen.getByText("Complete acquisition")).toBeVisible();
  });

  it("keeps imported algorithm claims visibly non-equivalent", async () => {
    renderApp("ready", "/assets/treasury-batch");
    expect(await screen.findByRole("heading", { level: 1, name: "Treasury Batch" })).toBeVisible();
    expect(screen.getByText("RSA")).toBeVisible();
    expect(screen.getByText(/This imported record is not equivalent to a native signed scan/)).toBeVisible();
    expect(screen.getByText(/Imported · verified/)).toBeVisible();
  });

  it("renders immutable history and only server-authored comparison meaning", async () => {
    const user = userEvent.setup();
    renderApp("ready", "/assets/payments-api/history");
    expect(await screen.findByRole("heading", { level: 1, name: "Scan history and comparison" })).toBeVisible();
    expect(screen.getByRole("region", { name: "Scrollable evidence history table" })).toHaveAttribute("tabindex", "0");
    expect(await screen.findByText("Equivalent acquisition class", { exact: false })).toBeVisible();
    await user.selectOptions(screen.getByRole("combobox", { name: "Baseline evidence" }), "EXTERNAL_EVIDENCE_IMPORT|fixture-payments-import");
    expect(await screen.findByText("Non-equivalent acquisition classes", { exact: false })).toBeVisible();
    expect(screen.getByText(/Native and imported evidence must not be treated as interchangeable/)).toBeVisible();
    expect(screen.getAllByText("Server reports a change").length).toBeGreaterThan(0);
  });

  it("renders only current direct one-hop relationships", async () => {
    renderApp("ready", "/assets/payments-api/relationships");
    expect(await screen.findByRole("heading", { level: 1, name: "Direct asset relationships" })).toBeVisible();
    expect(screen.getByText(/does not traverse the graph/)).toBeVisible();
    expect(screen.getByRole("region", { name: "Scrollable direct relationship table" })).toHaveAttribute("tabindex", "0");
    expect(screen.getByRole("link", { name: "Identity Service" })).toHaveAttribute("href", "/assets/identity-service");
    expect(screen.getByText("calls")).toBeVisible();
    expect(screen.queryByText("relationship_json")).not.toBeInTheDocument();
  });

  it("renders an unknown valid asset identifier as not found", async () => {
    renderApp("ready", "/assets/not-a-real-asset");
    expect(await screen.findByRole("heading", { name: "Page not found" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Dashboard unavailable" })).not.toBeInTheDocument();
  });

  it("renders explicit empty, unavailable and expired-session states", async () => {
    const empty = renderApp("empty");
    expect(await screen.findByRole("heading", { name: "No governed assets" })).toBeVisible();
    empty.unmount();
    const unavailable = renderApp("unavailable");
    expect(await screen.findByRole("heading", { name: "Dashboard unavailable" })).toBeVisible();
    unavailable.unmount();
    renderApp("unauthenticated");
    expect(await screen.findByRole("heading", { name: "Your session is unavailable" })).toBeVisible();
    expect(screen.getByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/auth/login?return_route=portfolio");
  });
});
