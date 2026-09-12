import { useEffect, useRef, useState } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type BindingState, type Candidate, type Plane, type PreparedTransition, type ProviderRepository, type RuntimeCapabilityStatus, type TransitionAction } from "./api";
import styles from "./App.module.css";

export function ProviderTransitionControls({ candidate, rollbackCandidate, binding, repository, onChanged, onAccessLost, onConflict }: {
  readonly candidate: Candidate; readonly binding: BindingState; readonly repository: ProviderRepository;
  readonly rollbackCandidate?: Candidate | undefined;
  readonly onChanged: (plane: Plane) => void; readonly onAccessLost: () => void; readonly onConflict: () => void;
}) {
  const [action, setAction] = useState<TransitionAction | null>(null);
  const [prepared, setPrepared] = useState<PreparedTransition | null>(null);
  const pending = useRef<PreparedTransition | null>(null);
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [runtime, setRuntime] = useState<{ readonly candidate: RuntimeCapabilityStatus; readonly rollback?: RuntimeCapabilityStatus } | "loading" | "error">("loading");
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => { clearInterval(timer); request.current?.abort(); pending.current?.cancel(); }; }, []);
  useEffect(() => {
    const controller = new AbortController(); setRuntime("loading");
    void (async () => { try {
      const [current, previous] = await Promise.all([repository.runtimeStatus(candidate, controller.signal),
        rollbackCandidate === undefined ? Promise.resolve(undefined) : repository.runtimeStatus(rollbackCandidate, controller.signal)]);
      if (!controller.signal.aborted) setRuntime({ candidate: current, ...(previous === undefined ? {} : { rollback: previous }) });
    } catch { if (!controller.signal.aborted) setRuntime("error"); } })();
    return () => controller.abort();
  }, [candidate, rollbackCandidate, repository]);
  const enabled = repository.prepareTransition !== undefined;
  const activationAvailable = typeof runtime === "object" && runtime.candidate.availability === "AVAILABLE";
  const rollbackRuntimeAvailable = typeof runtime === "object" && (binding.rollback?.source === "INSTALLED_MANAGED_LOCAL" ||
    runtime.rollback?.availability === "AVAILABLE");
  const canEnable = activationAvailable && candidate.state === "TESTED" && candidate.latest_test_id !== undefined && binding.current.provider_id !== candidate.provider_id;
  const canRollback = rollbackRuntimeAvailable && candidate.state === "ACTIVE" && binding.current.provider_id === candidate.provider_id && binding.rollback?.eligible === true && Date.parse(binding.rollback.expires_at) > now;
  const expired = prepared !== null && Date.parse(prepared.expiresAt) <= now;
  function discard() { pending.current?.cancel(); pending.current = null; setPrepared(null); setAction(null); setError(""); }
  async function review(nextAction: TransitionAction) {
    if (request.current !== null || repository.prepareTransition === undefined) return;
    const controller = new AbortController(); request.current = controller; setBusy(true); setError("");
    try {
      const next = await repository.prepareTransition(nextAction, candidate, binding, controller.signal);
      if (controller.signal.aborted) { next.cancel(); return; }
      pending.current = next; setPrepared(next); setAction(nextAction);
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof ProviderAPIError && [401, 403].includes(cause.status) ? "Administrator access or organization policy prevents this action. Check the required authentication or approval." : "The change could not be prepared. Refresh the provider state and try again.");
    } finally { if (request.current === controller) request.current = null; if (!controller.signal.aborted) setBusy(false); }
  }
  async function execute() {
    if (request.current !== null || prepared === null || expired) return;
    const controller = new AbortController(); request.current = controller; setBusy(true); setError("");
    try {
      await prepared.execute(controller.signal);
      if (!controller.signal.aborted) { pending.current = null; setPrepared(null); onChanged(candidate.access_plane); }
    } catch (cause) {
      if (controller.signal.aborted) return;
      if (cause instanceof ProviderAPIError && [401, 403].includes(cause.status)) { discard(); onAccessLost(); }
      else if (cause instanceof ProviderAPIError && cause.status === 409) { discard(); onConflict(); }
      else if (cause instanceof ProviderAPIError && cause.status === 503) setError("The outcome is uncertain. Retry this exact confirmation before it expires. If access has changed, sign in through the active provider and inspect the current state.");
      else { discard(); setError("The change could not be completed. Refresh the current state before reviewing again."); }
    } finally { if (request.current === controller) request.current = null; if (!controller.signal.aborted) setBusy(false); }
  }
  return <section className={styles.next} aria-label="Provider activation and rollback">
    <h2>Provider activation and rollback</h2>
    <p>Changes apply to the {candidate.access_plane === "ADMINISTRATION" ? "administration portal" : "user dashboard"}. Existing sessions for the replaced provider will be revoked.</p>
    {runtime === "loading" && <p role="status">Checking the exact deployment runtime for this provider version…</p>}
    {runtime === "error" && <p role="alert">Deployment runtime status could not be verified. Activation remains blocked.</p>}
    {typeof runtime === "object" && <p><strong>Deployment runtime: {runtime.candidate.availability === "AVAILABLE" ? "Available" : "Unavailable"}.</strong> {runtime.candidate.availability === "AVAILABLE" ? `Verified for ${runtime.candidate.runtime_profile} until ${runtime.candidate.valid_until}.` : "The exact provider version cannot be enabled until its login and session runtime is deployed."}</p>}
    {binding.rollback?.source === "EXTERNAL_CANDIDATE" && typeof runtime === "object" && <p><strong>Rollback target runtime: {runtime.rollback?.availability === "AVAILABLE" ? "Available" : "Unavailable"}.</strong> An external rollback remains blocked unless the exact previous provider runtime is available.</p>}
    {!enabled && <p>This synthetic preview does not change authentication configuration.</p>}
    {error !== "" && <p role="alert">{error}</p>}
    {prepared === null ? <div className={styles.formActions}>
      <ActionButton isDisabled={!enabled || busy || !canEnable} onPress={() => { void review("enable"); }}>Review enablement</ActionButton>
      <ActionButton variant="quiet" isDisabled={!enabled || busy || !canRollback} onPress={() => { void review("rollback"); }}>Review rollback</ActionButton>
      <p>A test must still be valid and organization requirements must be met. Rollback is available only within its approved window.</p>
    </div> : <div className={styles.review} role="region" aria-label="Provider change confirmation">
      <h3>{action === "enable" ? `Enable ${candidate.display_name}?` : `Restore ${binding.rollback?.provider_id}?`}</h3>
      <p>{action === "enable" ? `This replaces ${binding.current.provider_id} with ${candidate.provider_id}.` : `This disables ${candidate.provider_id} and restores the exact previous provider.`}</p>
      {candidate.access_plane === "ADMINISTRATION" && <p>Your administrator session may end. You will need to sign in through the active provider.</p>}
      <p>{expired ? "Confirmation expired. Cancel and review again." : `Confirmation expires ${prepared.expiresAt}.`}</p>
      <div className={styles.formActions}><ActionButton isDisabled={busy || expired} onPress={() => { void execute(); }}>{action === "enable" ? "Confirm enable provider" : "Confirm rollback provider"}</ActionButton><ActionButton variant="quiet" isDisabled={busy} onPress={discard}>Cancel change</ActionButton></div>
    </div>}
  </section>;
}
