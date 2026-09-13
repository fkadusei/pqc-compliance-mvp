import { useEffect, useState } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type ChangePolicy, type Plane, type PolicyDraft, type PolicyProposal, type PolicyProposalView, type ProviderRepository } from "./api";
import styles from "./App.module.css";

type PolicyState = { readonly phase: "loading" } | { readonly phase: "missing" } |
  { readonly phase: "error" } | { readonly phase: "ready"; readonly policy: ChangePolicy; readonly history: readonly PolicyProposalView[] };

const activeStatuses = new Set(["AWAITING_APPROVAL", "READY_TO_ACTIVATE"]);
const baseline: PolicyDraft = { minimum_strength: "AAL1", maximum_authentication_age_seconds: 900, require_approval: false };

export function ProviderPolicyControls({ plane, organization, subject, repository, onChanged }: {
  readonly plane: Plane; readonly organization: string; readonly subject: string; readonly repository: ProviderRepository;
  readonly onChanged: (message: string) => void;
}) {
  const [state, setState] = useState<PolicyState>({ phase: "loading" });
  const [refresh, setRefresh] = useState(0), [busy, setBusy] = useState(false), [editing, setEditing] = useState(false), [error, setError] = useState("");
  const [draft, setDraft] = useState<PolicyDraft>(baseline);
  useEffect(() => {
    const controller = new AbortController(); setState({ phase: "loading" }); setEditing(false); setError("");
    if (repository.readPolicy === undefined || repository.listPolicyProposalHistory === undefined) { setState({ phase: "error" }); return () => controller.abort(); }
    void Promise.all([repository.readPolicy(plane, organization, controller.signal), repository.listPolicyProposalHistory(plane, organization, controller.signal)])
      .then(([policy, history]) => { if (!controller.signal.aborted) { setState({ phase: "ready", policy, history }); setDraft({ minimum_strength: policy.minimum_strength, maximum_authentication_age_seconds: policy.maximum_authentication_age_seconds, require_approval: policy.require_approval }); } })
      .catch((cause: unknown) => { if (!controller.signal.aborted) setState(cause instanceof ProviderAPIError && cause.status === 409 ? { phase: "missing" } : { phase: "error" }); });
    return () => controller.abort();
  }, [repository, plane, organization, refresh]);
  async function initialize() {
    if (repository.initializePolicies === undefined || busy) return;
    setBusy(true); setError("");
    try { await repository.initializePolicies(organization, new AbortController().signal); onChanged("Provider change-policy baselines were initialized."); setRefresh((value) => value + 1); }
    catch { setError("Baseline initialization was denied or conflicted. Refresh and verify current administrator authority."); }
    finally { setBusy(false); }
  }
  async function propose() {
    if (state.phase !== "ready" || repository.proposePolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { const proposal = await repository.proposePolicy(draft, state.policy, subject, new AbortController().signal); onChanged(`Policy proposal ${proposal.proposal_id} is ready for review.`); setEditing(false); setRefresh((value) => value + 1); }
    catch (cause) { setError(cause instanceof ProviderAPIError && cause.status === 409 ? "The policy changed, the proposal is a no-op, or an equivalent proposal already exists. Refresh before trying again." : "The policy proposal was denied safely."); }
    finally { setBusy(false); }
  }
  async function approve(proposal: PolicyProposal) {
    if (repository.approvePolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { await repository.approvePolicy(proposal, subject, new AbortController().signal); onChanged(`Proposal ${proposal.proposal_id} has a five-minute independent approval.`); setRefresh((value) => value + 1); }
    catch { setError("Approval was denied. The approver must be a different current administrator and the proposal must still match active policy."); }
    finally { setBusy(false); }
  }
  async function activate(proposal: PolicyProposal) {
    if (repository.applyPolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { const result = await repository.applyPolicy(proposal, subject, new AbortController().signal); onChanged(`Provider change policy version ${result.policy.version} is active.`); setRefresh((value) => value + 1); }
    catch (cause) { setError(cause instanceof ProviderAPIError && cause.status === 403 ? "The current policy requires stronger authentication or an unexpired independent approval." : "The proposal is withdrawn, stale, expired, or conflicts with current policy. Refresh before retrying."); }
    finally { setBusy(false); }
  }
  async function withdraw(proposal: PolicyProposal) {
    if (repository.withdrawPolicy === undefined || busy) return;
    setBusy(true); setError("");
    try { await repository.withdrawPolicy(proposal, subject, new AbortController().signal); onChanged(`Proposal ${proposal.proposal_id} was withdrawn. Its audit history was retained.`); setRefresh((value) => value + 1); }
    catch { setError("The proposal could not be withdrawn. It may already be applied, expired, withdrawn, or owned by another administrator."); }
    finally { setBusy(false); }
  }
  const active = state.phase === "ready" ? state.history.filter((view) => activeStatuses.has(view.status)) : [];
  const historical = state.phase === "ready" ? state.history.filter((view) => !activeStatuses.has(view.status)) : [];
  return <section className={styles.policyPanel} aria-label="Provider change policy">
    <div className={styles.formHeading}><div><p className={styles.eyebrow}>PROVIDER CHANGE GOVERNANCE</p><h2>Authentication change policy</h2><p>This policy controls provider configuration changes. It never determines cryptographic RED, YELLOW, GREEN or GRAY posture.</p></div></div>
    {error !== "" && <p className={styles.formError} role="alert">{error}</p>}
    {state.phase === "loading" && <p role="status">Loading current policy and proposal lifecycle…</p>}
    {state.phase === "error" && <p role="alert">Policy state could not be loaded safely. No cached policy is shown.</p>}
    {state.phase === "missing" && <div className={styles.formActions}><p>This organization predates durable provider policy. Initialize the exact product baseline before making provider changes.</p><ActionButton isDisabled={busy || repository.initializePolicies === undefined} onPress={() => { void initialize(); }}>Initialize policy baseline</ActionButton></div>}
    {state.phase === "ready" && <>
      <div className={styles.policySummary}><span>Version <strong>{state.policy.version}</strong></span><span>Minimum authentication <strong>{state.policy.minimum_strength}</strong></span><span>Maximum age <strong>{Math.floor(state.policy.maximum_authentication_age_seconds / 60)} minutes</strong></span><span>Independent approval <strong>{state.policy.require_approval ? "Required" : "Not required"}</strong></span></div>
      {!editing ? <PolicyEditActions policy={state.policy} busy={busy} onEdit={() => setEditing(true)} onReset={() => { setDraft(baseline); setEditing(true); }} /> : <div className={styles.policyGrid}>
        <label>Minimum authentication<select value={draft.minimum_strength} onChange={(event) => setDraft({ ...draft, minimum_strength: event.target.value as PolicyDraft["minimum_strength"] })}><option value="AAL1">AAL1</option><option value="AAL2">AAL2</option><option value="AAL3">AAL3</option></select></label>
        <label>Maximum authentication age (minutes)<input type="number" min={1} max={1440} value={draft.maximum_authentication_age_seconds / 60} onChange={(event) => setDraft({ ...draft, maximum_authentication_age_seconds: Math.trunc(Number(event.target.value) * 60) })} /></label>
        <label className={styles.policyCheck}><input type="checkbox" checked={draft.require_approval} onChange={(event) => setDraft({ ...draft, require_approval: event.target.checked })} /> Require a different current administrator</label>
        <div className={styles.formActions}><ActionButton isDisabled={busy || repository.proposePolicy === undefined} onPress={() => { void propose(); }}>Review policy change</ActionButton><ActionButton variant="quiet" isDisabled={busy} onPress={() => { setEditing(false); setDraft({ minimum_strength: state.policy.minimum_strength, maximum_authentication_age_seconds: state.policy.maximum_authentication_age_seconds, require_approval: state.policy.require_approval }); }}>Cancel editing</ActionButton></div>
      </div>}
      <p className={styles.muted}>The active policy authorizes the operation. The proposed replacement cannot authorize itself. A proposal expires after 15 minutes.</p>
      <h3>Active proposals <span className={styles.count}>{active.length}</span></h3>
      {active.length === 0 ? <p className={styles.muted}>No actionable proposals for the current policy version.</p> : <ul className={styles.policyList}>{active.map((view) => <li key={view.proposal.proposal_id}><PolicyProposalSummary view={view} /><PolicyProposalActions view={view} subject={subject} busy={busy} repository={repository} onActivate={activate} onApprove={approve} onWithdraw={withdraw} /></li>)}</ul>}
      <details className={styles.policyHistory}><summary>Proposal history ({historical.length})</summary>{historical.length === 0 ? <p className={styles.muted}>No applied, withdrawn, superseded or expired proposals.</p> : <ul className={styles.policyList}>{historical.map((view) => <li key={view.proposal.proposal_id}><PolicyProposalSummary view={view} /></li>)}</ul>}</details>
    </>}
  </section>;
}

function PolicyEditActions({ policy, busy, onEdit, onReset }: { readonly policy: ChangePolicy; readonly busy: boolean; readonly onEdit: () => void; readonly onReset: () => void }) {
  const atBaseline = policy.minimum_strength === baseline.minimum_strength && policy.maximum_authentication_age_seconds === baseline.maximum_authentication_age_seconds && policy.require_approval === baseline.require_approval;
  return <div className={styles.formActions}><ActionButton isDisabled={busy} onPress={onEdit}>Edit policy</ActionButton><ActionButton variant="quiet" isDisabled={busy || atBaseline} onPress={onReset}>Reset to baseline</ActionButton><span>Policy versions cannot be deleted; replacement preserves audit history.</span></div>;
}

function PolicyProposalSummary({ view }: { readonly view: PolicyProposalView }) {
  const proposal = view.proposal;
  return <div><strong>{view.status.replaceAll("_", " ")}</strong><span>{proposal.impact} · version {proposal.current_policy.version} → {proposal.proposed_policy.version} · {proposal.proposed_policy.minimum_strength} · {Math.floor(proposal.proposed_policy.maximum_authentication_age_seconds / 60)} minutes · approval {proposal.proposed_policy.require_approval ? "required" : "not required"}</span><small>Proposed by {proposal.actor_subject} · expires {new Date(proposal.expires_at).toLocaleString()}</small></div>;
}

function PolicyProposalActions({ view, subject, busy, repository, onActivate, onApprove, onWithdraw }: { readonly view: PolicyProposalView; readonly subject: string; readonly busy: boolean; readonly repository: ProviderRepository; readonly onActivate: (proposal: PolicyProposal) => Promise<void>; readonly onApprove: (proposal: PolicyProposal) => Promise<void>; readonly onWithdraw: (proposal: PolicyProposal) => Promise<void> }) {
  const proposal = view.proposal;
  if (proposal.actor_subject === subject) return <div className={styles.formActions}><ActionButton isDisabled={busy || repository.applyPolicy === undefined || view.status !== "READY_TO_ACTIVATE"} onPress={() => { void onActivate(proposal); }}>Activate policy version</ActionButton><ActionButton variant="quiet" isDisabled={busy || repository.withdrawPolicy === undefined} onPress={() => { void onWithdraw(proposal); }}>Withdraw proposal</ActionButton>{view.status === "AWAITING_APPROVAL" && <span>A different current administrator must approve first.</span>}</div>;
  if (view.status === "AWAITING_APPROVAL") return <ActionButton isDisabled={busy || repository.approvePolicy === undefined} onPress={() => { void onApprove(proposal); }}>Approve for five minutes</ActionButton>;
  return <span>Ready for the proposing administrator to activate.</span>;
}
