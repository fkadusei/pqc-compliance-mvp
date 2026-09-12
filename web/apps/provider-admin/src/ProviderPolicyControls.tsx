import { useEffect, useState } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type ChangePolicy, type Plane, type PolicyDraft, type PolicyProposal, type ProviderRepository } from "./api";
import styles from "./App.module.css";

type PolicyState = { readonly phase: "loading" } | { readonly phase: "missing" } |
  { readonly phase: "error" } | { readonly phase: "ready"; readonly policy: ChangePolicy; readonly proposals: readonly PolicyProposal[] };

export function ProviderPolicyControls({ plane, organization, subject, repository, onChanged }: {
  readonly plane: Plane; readonly organization: string; readonly subject: string; readonly repository: ProviderRepository;
  readonly onChanged: (message: string) => void;
}) {
  const [state, setState] = useState<PolicyState>({ phase: "loading" });
  const [refresh, setRefresh] = useState(0), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [draft, setDraft] = useState<PolicyDraft>({ minimum_strength: "AAL1", maximum_authentication_age_seconds: 900, require_approval: false });
  useEffect(() => {
    const controller = new AbortController(); setState({ phase: "loading" }); setError("");
    if (repository.readPolicy === undefined || repository.listPolicyProposals === undefined) { setState({ phase: "error" }); return () => controller.abort(); }
    void Promise.all([repository.readPolicy(plane, organization, controller.signal), repository.listPolicyProposals(plane, organization, controller.signal)])
      .then(([policy, proposals]) => { if (!controller.signal.aborted) { setState({ phase: "ready", policy, proposals }); setDraft({ minimum_strength: policy.minimum_strength, maximum_authentication_age_seconds: policy.maximum_authentication_age_seconds, require_approval: policy.require_approval }); } })
      .catch((cause: unknown) => { if (!controller.signal.aborted) setState(cause instanceof ProviderAPIError && cause.status === 409 ? { phase: "missing" } : { phase: "error" }); });
    return () => controller.abort();
  }, [repository, plane, organization, refresh]);
  async function initialize() {
    if (repository.initializePolicies === undefined || busy) return;
    const controller = new AbortController(); setBusy(true); setError("");
    try { await repository.initializePolicies(organization, controller.signal); onChanged("Provider change-policy baselines were initialized."); setRefresh((value) => value + 1); }
    catch { setError("Baseline initialization was denied or conflicted. Refresh and verify current administrator authority."); }
    finally { setBusy(false); }
  }
  async function propose() {
    if (state.phase !== "ready" || repository.proposePolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { const proposal = await repository.proposePolicy(draft, state.policy, subject, new AbortController().signal); onChanged(`Policy proposal ${proposal.proposal_id} is ready for review.`); setRefresh((value) => value + 1); }
    catch (cause) { setError(cause instanceof ProviderAPIError && cause.status === 409 ? "The policy changed, the proposal is a no-op, or the request conflicted. Refresh before trying again." : "The policy proposal was denied safely."); }
    finally { setBusy(false); }
  }
  async function approve(proposal: PolicyProposal) {
    if (repository.approvePolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { await repository.approvePolicy(proposal, subject, new AbortController().signal); onChanged(`Proposal ${proposal.proposal_id} has a five-minute independent approval.`); }
    catch { setError("Approval was denied. The approver must be a different current administrator and the proposal must still match active policy."); }
    finally { setBusy(false); }
  }
  async function apply(proposal: PolicyProposal) {
    if (repository.applyPolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { const result = await repository.applyPolicy(proposal, subject, new AbortController().signal); onChanged(`Provider change policy version ${result.policy.version} is active.`); setRefresh((value) => value + 1); }
    catch (cause) { setError(cause instanceof ProviderAPIError && cause.status === 403 ? "The current policy requires stronger authentication or an unexpired independent approval." : "The proposal is stale, expired, or conflicts with current policy. Refresh before retrying."); }
    finally { setBusy(false); }
  }
  return <section className={styles.policyPanel} aria-label="Provider change policy">
    <div className={styles.formHeading}><div><p className={styles.eyebrow}>PROVIDER CHANGE GOVERNANCE</p><h2>Authentication change policy</h2><p>This policy controls provider configuration changes. It never determines cryptographic RED, YELLOW, GREEN or GRAY posture.</p></div></div>
    {error !== "" && <p className={styles.formError} role="alert">{error}</p>}
    {state.phase === "loading" && <p role="status">Loading current policy and active proposals…</p>}
    {state.phase === "error" && <p role="alert">Policy state could not be loaded safely. No cached policy is shown.</p>}
    {state.phase === "missing" && <div className={styles.formActions}><p>This organization predates durable provider policy. Initialize the exact product baseline before making provider changes.</p><ActionButton isDisabled={busy || repository.initializePolicies === undefined} onPress={() => { void initialize(); }}>Initialize policy baseline</ActionButton></div>}
    {state.phase === "ready" && <>
      <div className={styles.policySummary}><span>Version <strong>{state.policy.version}</strong></span><span>Minimum authentication <strong>{state.policy.minimum_strength}</strong></span><span>Maximum age <strong>{Math.floor(state.policy.maximum_authentication_age_seconds / 60)} minutes</strong></span><span>Independent approval <strong>{state.policy.require_approval ? "Required" : "Not required"}</strong></span></div>
      <div className={styles.policyGrid}>
        <label>Minimum authentication<select value={draft.minimum_strength} onChange={(event) => setDraft({ ...draft, minimum_strength: event.target.value as PolicyDraft["minimum_strength"] })}><option value="AAL1">AAL1</option><option value="AAL2">AAL2</option><option value="AAL3">AAL3</option></select></label>
        <label>Maximum authentication age (minutes)<input type="number" min={1} max={1440} value={draft.maximum_authentication_age_seconds / 60} onChange={(event) => setDraft({ ...draft, maximum_authentication_age_seconds: Math.trunc(Number(event.target.value) * 60) })} /></label>
        <label className={styles.policyCheck}><input type="checkbox" checked={draft.require_approval} onChange={(event) => setDraft({ ...draft, require_approval: event.target.checked })} /> Require a different current administrator</label>
        <ActionButton isDisabled={busy || repository.proposePolicy === undefined} onPress={() => { void propose(); }}>Review policy change</ActionButton>
      </div>
      <p className={styles.muted}>The active policy authorizes the operation. The proposed replacement cannot authorize itself. A proposal expires after 15 minutes.</p>
      <h3>Active proposals</h3>
      {state.proposals.length === 0 ? <p className={styles.muted}>No active proposals for this access plane.</p> : <ul className={styles.policyList}>{state.proposals.map((proposal) => <li key={proposal.proposal_id}>
        <div><strong>{proposal.impact === "TIGHTENING" ? "Tightening" : proposal.impact === "RELAXING" ? "Relaxing" : "Mixed impact"}</strong><span>Version {proposal.current_policy.version} → {proposal.proposed_policy.version} · {proposal.proposed_policy.minimum_strength} · {Math.floor(proposal.proposed_policy.maximum_authentication_age_seconds / 60)} minutes · approval {proposal.proposed_policy.require_approval ? "required" : "not required"}</span><small>Proposed by {proposal.actor_subject} · expires {new Date(proposal.expires_at).toLocaleString()}</small></div>
        <div className={styles.formActions}>{proposal.actor_subject === subject ? <><ActionButton isDisabled={busy || repository.applyPolicy === undefined} onPress={() => { void apply(proposal); }}>Apply proposal</ActionButton>{(proposal.current_policy.require_approval || proposal.proposed_policy.require_approval && !proposal.current_policy.require_approval) && <span>A different current administrator must approve first.</span>}</> : proposal.current_policy.require_approval || proposal.proposed_policy.require_approval && !proposal.current_policy.require_approval ? <ActionButton isDisabled={busy || repository.approvePolicy === undefined} onPress={() => { void approve(proposal); }}>Approve for five minutes</ActionButton> : <span>Only the proposing administrator can apply.</span>}</div>
      </li>)}</ul>}
    </>}
  </section>;
}
