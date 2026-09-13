import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ProviderPolicyControls } from "./ProviderPolicyControls";
import { createPreviewRepository } from "./fixtures";
import type { ChangePolicy, PolicyProposal, ProviderRepository } from "./api";

describe("provider policy controls", () => {
  it("reviews and applies a policy without treating it as crypto posture", async () => {
    const repository = createPreviewRepository(), onChanged = vi.fn();
    const user = userEvent.setup();
    render(<ProviderPolicyControls plane="ADMINISTRATION" organization="preview-organization" subject="preview-person" repository={repository} onChanged={onChanged} />);
    expect(await screen.findByText("Authentication change policy")).toBeInTheDocument();
    expect(screen.getByText(/never determines cryptographic RED/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Edit policy" }));
    expect(await screen.findByLabelText("Minimum authentication")).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Maximum authentication age (minutes)"));
    await user.type(screen.getByLabelText("Maximum authentication age (minutes)"), "10");
    await user.click(screen.getByRole("button", { name: "Review policy change" }));
    expect(await screen.findByText(/READY TO ACTIVATE/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Activate policy version" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith("Provider change policy version 2 is active."));
    const reset = await screen.findByRole("button", { name: "Reset to baseline" });
    await waitFor(() => expect(reset).toBeEnabled());
    await user.click(reset);
    expect(screen.getByLabelText("Maximum authentication age (minutes)")).toHaveValue(15);
  });

  it("offers an exact pending proposal only to a different approver", async () => {
    const current: ChangePolicy = { schema_version: "1.0.0", organization_id: "preview-organization", access_plane: "ADMINISTRATION",
      version: 2, minimum_strength: "AAL1", maximum_authentication_age_seconds: 600, require_approval: true,
      policy_digest: `sha3-384:${"7".repeat(96)}` };
    const proposal: PolicyProposal = { schema_version: "1.0.0", organization_id: current.organization_id, proposal_id: "other-proposal",
      actor_subject: "other-administrator", current_policy: current, proposed_policy: { ...current, version: 3, require_approval: false,
        policy_digest: `sha3-384:${"8".repeat(96)}` }, command_digest: `sha3-384:${"9".repeat(96)}`, impact: "RELAXING",
      created_at: "2026-09-12T21:00:00Z", expires_at: "2026-09-12T21:15:00Z", replayed: false };
    const approve = vi.fn().mockResolvedValue({});
    const base = createPreviewRepository();
    const repository: ProviderRepository = { ...base, readPolicy: async () => current,
      listPolicyProposalHistory: async () => [{ proposal, status: "AWAITING_APPROVAL" }], approvePolicy: approve };
    const user = userEvent.setup();
    render(<ProviderPolicyControls plane="ADMINISTRATION" organization="preview-organization" subject="reviewer" repository={repository} onChanged={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: "Approve for five minutes" }));
    expect(approve).toHaveBeenCalledWith(proposal, "reviewer", expect.any(AbortSignal));
    expect(screen.queryByRole("button", { name: "Activate policy version" })).not.toBeInTheDocument();
  });

  it("withdraws instead of deleting and moves the proposal into history", async () => {
    const repository = createPreviewRepository(), user = userEvent.setup();
    render(<ProviderPolicyControls plane="ADMINISTRATION" organization="preview-organization" subject="preview-person" repository={repository} onChanged={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: "Edit policy" }));
    await user.clear(screen.getByLabelText("Maximum authentication age (minutes)"));
    await user.type(screen.getByLabelText("Maximum authentication age (minutes)"), "10");
    await user.click(screen.getByRole("button", { name: "Review policy change" }));
    await user.click(await screen.findByRole("button", { name: "Withdraw proposal" }));
    await waitFor(() => expect(screen.getByText(/Active proposals/)).toHaveTextContent("0"));
    await user.click(screen.getByText(/Proposal history \(1\)/));
    expect(await screen.findByText("WITHDRAWN")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Activate policy version" })).not.toBeInTheDocument();
  });
});
