import { describe, expect, it, vi } from "vitest";
import { createPrivateProviderRepository, parseChangePolicy, parsePolicyProposal, parsePolicyProposalList, type ChangePolicy, type PolicyProposal } from "./api";

const policy = (): ChangePolicy => ({ schema_version: "1.0.0", organization_id: "org-1", access_plane: "ADMINISTRATION",
  version: 1, minimum_strength: "AAL1", maximum_authentication_age_seconds: 900, require_approval: false,
  policy_digest: `sha3-384:${"1".repeat(96)}` });
const proposal = (): PolicyProposal => ({ schema_version: "1.0.0", organization_id: "org-1", proposal_id: "proposal-1",
  actor_subject: "actor-1", current_policy: policy(), proposed_policy: { ...policy(), version: 2, minimum_strength: "AAL2",
    maximum_authentication_age_seconds: 600, require_approval: true, policy_digest: `sha3-384:${"2".repeat(96)}` },
  command_digest: `sha3-384:${"3".repeat(96)}`, impact: "TIGHTENING", created_at: "2026-09-12T21:00:00Z",
  expires_at: "2026-09-12T21:15:00Z", replayed: false });

describe("provider change policy API", () => {
  it("strictly validates policy and proposal output", () => {
    expect(parseChangePolicy(policy(), "org-1", "ADMINISTRATION").version).toBe(1);
    expect(parsePolicyProposal(proposal(), "org-1", "ADMINISTRATION").impact).toBe("TIGHTENING");
    expect(parsePolicyProposalList({ schema_version: "1.0.0", proposals: [proposal()] }, "org-1", "ADMINISTRATION")).toHaveLength(1);
    for (const mutate of [
      (value: ChangePolicy) => { Object.assign(value, { organization_id: "other-org" }); },
      (value: ChangePolicy) => { Object.assign(value, { maximum_authentication_age_seconds: 0 }); },
      (value: ChangePolicy) => { Object.assign(value, { minimum_strength: "AAL4" }); },
      (value: ChangePolicy) => { Object.assign(value, { policy_digest: `sha256:${"0".repeat(64)}` }); },
      (value: ChangePolicy) => { Object.assign(value, { credential: "forbidden" }); },
    ]) { const value = structuredClone(policy()); mutate(value); expect(() => parseChangePolicy(value, "org-1", "ADMINISTRATION")).toThrow(); }
    const changed = structuredClone(proposal()); Object.assign(changed.proposed_policy, { version: 3 });
    expect(() => parsePolicyProposal(changed, "org-1", "ADMINISTRATION")).toThrow();
    const secret = structuredClone(proposal()); Object.assign(secret, { client_secret: "forbidden" });
    expect(() => parsePolicyProposal(secret, "org-1", "ADMINISTRATION")).toThrow();
  });

  it("uses fixed same-origin paths, CSRF and exact expected policy identity", async () => {
    const value = proposal();
    const fetcher = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(JSON.stringify(policy()), { headers: { "Content-Type": "application/json" } }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ schema_version: "1.0.0", proposals: [value] }), { headers: { "Content-Type": "application/json" } }))
      .mockResolvedValueOnce(new Response(JSON.stringify(value), { headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("crypto", { randomUUID: () => "123e4567-e89b-42d3-a456-426614174000" });
    const csrf = "S".repeat(43);
    const repository = createPrivateProviderRepository("https://admin.example.test", fetcher, () => `__Host-pqcscan-csrf=${csrf}`);
    expect((await repository.readPolicy!("ADMINISTRATION", "org-1", new AbortController().signal)).version).toBe(1);
    expect(await repository.listPolicyProposals!("ADMINISTRATION", "org-1", new AbortController().signal)).toHaveLength(1);
    await repository.proposePolicy!({ minimum_strength: "AAL2", maximum_authentication_age_seconds: 600, require_approval: true }, policy(), "actor-1", new AbortController().signal);
    expect(fetcher.mock.calls[0]![0]).toBe("https://admin.example.test/admin/api/identity-provider-change-policy?plane=ADMINISTRATION");
    expect(fetcher.mock.calls[1]![0]).toBe("https://admin.example.test/admin/api/identity-provider-change-policy/proposals?plane=ADMINISTRATION");
    const call = fetcher.mock.calls[2]!;
    expect(call[0]).toBe("https://admin.example.test/admin/api/identity-provider-change-policy/proposals");
    expect(call[1]?.headers).toMatchObject({ "X-CSRF-Token": csrf, "Content-Type": "application/json" });
    expect(JSON.parse(String(call[1]?.body))).toEqual({ schema_version: "1.0.0", request_id: "provider-policy-proposal-123e4567-e89b-42d3-a456-426614174000",
      access_plane: "ADMINISTRATION", expected_policy_version: 1, expected_policy_digest: policy().policy_digest,
      minimum_strength: "AAL2", maximum_authentication_age_seconds: 600, require_approval: true });
    vi.unstubAllGlobals();
  });
});
