import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { App } from "./App";

function renderApp() {
  return render(<MemoryRouter><App /></MemoryRouter>);
}

describe("PQCScan dashboard foundation", () => {
  it("renders the synthetic portfolio without hiding no-evidence or provenance", () => {
    renderApp();
    expect(screen.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
    expect(screen.getByText("Synthetic organization")).toBeVisible();
    expect(screen.getAllByText("No evidence").length).toBeGreaterThan(0);
    expect(screen.getByText("Native signed scans")).toBeVisible();
    expect(screen.getAllByText("Imported evidence").length).toBeGreaterThan(0);
    expect(screen.getByText("Legacy Signing Gateway")).toBeVisible();
    expect(screen.getByText("Never treated as GREEN")).toBeVisible();
  });

  it("keeps PQC, classical and standards dimensions explicit", () => {
    renderApp();
    const table = screen.getByRole("table", { name: /representative synthetic cryptographic assets/i });
    expect(table).toHaveTextContent("PQC");
    expect(table).toHaveTextContent("Classical");
    expect(table).toHaveTextContent("Standards");
    expect(table).toHaveTextContent("Imported evidence");
  });

  it("supports an accessible in-memory theme change", async () => {
    const user = userEvent.setup();
    const { container } = renderApp();
    const app = container.querySelector("[data-theme]");
    expect(app).toHaveAttribute("data-theme", "dark");
    await user.click(screen.getByRole("button", { name: "Switch to light theme" }));
    expect(app).toHaveAttribute("data-theme", "light");
    expect(screen.getByRole("button", { name: "Switch to dark theme" })).toBeVisible();
  });
});
