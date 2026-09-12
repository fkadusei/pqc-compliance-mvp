import { useEffect, useState } from "react";
import type { BrowserSession } from "@pqcscan/api-client";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, validateBindingCandidates, type BindingState, type Candidate, type Plane, type ProviderRepository } from "./api";
import styles from "./App.module.css";
import { CreateProviderForm } from "./CreateProviderForm";
import { TestProviderButton } from "./TestProviderButton";
import { ProviderTransitionControls } from "./ProviderTransitionControls";
import { ProviderPolicyControls } from "./ProviderPolicyControls";

type State = { readonly phase: "loading" } | { readonly phase: "error"; readonly denied: boolean } | { readonly phase: "ready"; readonly session: BrowserSession; readonly candidates: readonly Candidate[]; readonly binding: BindingState; readonly plane: Plane; readonly repository: ProviderRepository };
export function ProviderAdminApp({ repository }: { readonly repository: ProviderRepository }) {
  const [plane, setPlane] = useState<Plane>("ADMINISTRATION"); const [state, setState] = useState<State>({ phase: "loading" });
  const [selected, setSelected] = useState<string | null>(null); const [refresh, setRefresh] = useState(0); const [theme, setTheme] = useState<"dark" | "light" | "contrast">("dark");
  const [showCreate, setShowCreate] = useState(false); const [announcement, setAnnouncement] = useState("");
  useEffect(() => {
    const controller = new AbortController(); setState({ phase: "loading" }); setSelected(null);
    let expiry: ReturnType<typeof setTimeout> | undefined;
    void (async () => { try { const session = await repository.getSession(controller.signal); if (session.roles.length !== 1 || session.roles[0] !== "organization-admin") throw new ProviderAPIError(403); if (!(Date.parse(session.expires_at) > Date.now())) throw new ProviderAPIError(401); const [candidates, binding] = await Promise.all([repository.list(plane, session.organization_id, controller.signal), repository.binding(plane, session.organization_id, controller.signal)]); validateBindingCandidates(binding, candidates); const remaining = Date.parse(session.expires_at) - Date.now(); if (!(remaining > 0)) throw new ProviderAPIError(401); if (!controller.signal.aborted) { setState({ phase: "ready", session, candidates, binding, plane, repository }); expiry = setTimeout(() => { setSelected(null); setState({ phase: "error", denied: true }); }, Math.min(remaining, 2_147_483_647)); } } catch (error) { if (!controller.signal.aborted) setState({ phase: "error", denied: error instanceof ProviderAPIError && [401, 403].includes(error.status) }); } })();
    return () => { controller.abort(); if (expiry !== undefined) clearTimeout(expiry); };
  }, [repository, plane, refresh]);
  const ready = state.phase === "ready" && state.plane === plane && state.repository === repository ? state : null;
  const candidate = ready?.candidates.find((item) => item.provider_id === selected);
  const preview = repository.mode === "fixture";
  return <div className={styles.app} data-theme={theme}>
    <a className={styles.skip} href="#provider-content">Skip to provider administration</a>
    <header className={styles.header}><div className={styles.brand}><span className={styles.mark}>P</span><div><strong>PQCScan</strong><small>Private administration</small></div></div><ActionButton variant="quiet" onPress={() => setTheme((value) => value === "dark" ? "light" : value === "light" ? "contrast" : "dark")}>Theme: {theme === "dark" ? "Dark" : theme === "light" ? "Light" : "High contrast"}</ActionButton></header>
    <main id="provider-content" className={styles.main} tabIndex={-1}>
      <div className={styles.breadcrumb}>Administration <span aria-hidden="true">/</span> Identity providers</div>
      <div className={styles.intro}><div><p className={styles.eyebrow}>IDENTITY &amp; ACCESS</p><h1>Identity providers</h1><p>Inspect external authentication configurations for administrators and dashboard users.</p></div><span className={styles.scope}>Organization scope</span></div>
      <div className={styles.notice} role="note"><strong>{preview ? "Synthetic preview — no live tenant data" : "Private API — server-governed access"}</strong><span> {preview ? "These examples create no accounts and perform no scans or configuration changes." : "Your session and organization are verified before configuration records are displayed."}</span></div>
      <section className={styles.toolbar} aria-label="Provider controls"><label>Access plane<select value={plane} onChange={(event) => { setPlane(event.target.value as Plane); setShowCreate(false); setAnnouncement(""); }}><option value="ADMINISTRATION">Administration portal</option><option value="USER">User dashboard</option></select></label><div className={styles.toolbarActions}><ActionButton isDisabled={ready === null} onPress={() => { setShowCreate((value) => !value); setAnnouncement(""); }}>{showCreate ? "Cancel add provider" : "Add provider candidate"}</ActionButton><ActionButton variant="quiet" isDisabled={state.phase === "loading"} onPress={() => setRefresh((value) => value + 1)}>Refresh</ActionButton></div></section>
      {announcement !== "" && <p className={styles.success} role="status">{announcement}</p>}
      {showCreate && ready !== null && <CreateProviderForm key={plane} plane={plane} organization={ready.session.organization_id} repository={repository} onClose={() => setShowCreate(false)} onCreated={(created) => { setShowCreate(false); setAnnouncement(`${created.display_name} was created as an inactive DRAFT candidate.`); setRefresh((value) => value + 1); }} />}
      {state.phase === "error" ? <section className={styles.panel} role="alert"><h2>{state.denied ? "Sign-in or access required" : "Provider list unavailable"}</h2><p>{state.denied ? "Use your approved private sign-in flow. This page does not grant administrator access." : "The response could not be safely loaded. No previous records are being shown."}</p><ActionButton onPress={() => setRefresh((value) => value + 1)}>Try again</ActionButton></section> : ready === null ? <p role="status">Verifying access and loading providers…</p> : <>
        <div className={styles.context}><span>Organization <strong>{ready.session.organization_id}</strong></span><span>Signed in as <strong>{ready.session.subject}</strong></span><span>{ready.candidates.length} external candidate{ready.candidates.length === 1 ? "" : "s"}</span></div>
        <BindingSummary binding={ready.binding} candidates={ready.candidates} />
        <ProviderPolicyControls plane={plane} organization={ready.session.organization_id} subject={ready.session.subject}
          repository={repository} onChanged={(message) => { setAnnouncement(message); }} />
        <div className={styles.columns}><section className={styles.panel} aria-label="External provider candidates"><h2>{plane === "ADMINISTRATION" ? "Administrator authentication" : "Dashboard authentication"}</h2><p className={styles.muted}>Configuration state is not cryptographic readiness. Managed-local installation is separate from these candidates.</p>
          {ready.candidates.length === 0 ? <div className={styles.empty}><h3>No external provider candidates</h3><p>This does not mean the installed login method is unavailable.</p></div> : <ul className={styles.list}>{ready.candidates.map((item) => <li key={item.provider_id}><button className={styles.provider} onClick={() => setSelected(item.provider_id)} aria-pressed={selected === item.provider_id}><span><strong>{item.display_name}</strong><small>{profileLabel(item.configuration.identity_profile)} · version {item.version}</small></span><span className={styles.badge}>{item.state}</span></button></li>)}</ul>}
        </section><section className={styles.panel} aria-label="Provider details">{candidate === undefined ? <div className={styles.empty}><p className={styles.eyebrow}>CONFIGURATION DETAILS</p><h2>Select a provider</h2><p>Inspect its protocol, mapping, assurance settings and safe reference metadata.</p></div> : <ProviderDetails candidate={candidate} />}</section></div>
      </>}
      {candidate !== undefined && <TestProviderButton key={`${plane}:${candidate.provider_id}:${candidate.version}`} candidate={candidate} repository={repository}
        onTested={(tested) => { setAnnouncement(`${tested.display_name} passed its one-time LDAP test and remains inactive.`); setRefresh((value) => value + 1); }} />}
      {candidate !== undefined && ready !== null && <ProviderTransitionControls key={`${plane}:${candidate.provider_id}:${candidate.version}:${ready.binding.binding_version}`} candidate={candidate}
        rollbackCandidate={ready.binding.rollback?.source === "EXTERNAL_CANDIDATE" ? ready.candidates.find((item) => item.provider_id === ready.binding.rollback?.provider_id) : undefined}
        binding={ready.binding} repository={repository}
        onChanged={(changedPlane) => { setShowCreate(false); setSelected(null); if (changedPlane === "ADMINISTRATION") { setState({ phase: "error", denied: true }); setAnnouncement("Authentication configuration changed. Sign in through the active private provider before continuing."); } else { setAnnouncement("Provider configuration updated. Current state reloaded."); setRefresh((value) => value + 1); } }}
        onAccessLost={() => { setShowCreate(false); setSelected(null); setState({ phase: "error", denied: true }); setAnnouncement("Access changed while submitting. The operation may have completed. Sign in through the active provider and inspect current state."); }}
        onConflict={() => { setAnnouncement("The provider state or confirmation changed. Review the refreshed state before trying again."); setRefresh((value) => value + 1); }} />}
      <section className={styles.next} aria-label="Implementation boundary"><h2>Production provider connectivity remains separate</h2><p>Provider policy, create, test, enable and rollback controls use guarded private APIs. The synthetic preview changes only in-memory examples. Production identity-provider ceremonies, token custody, listeners and deployment qualification remain separate.</p></section>
    </main>
  </div>;
}
function BindingSummary({ binding, candidates }: { readonly binding: BindingState; readonly candidates: readonly Candidate[] }) {
  const currentName = binding.current.provider_id === "local-managed" ? "Managed local" : candidates.find((candidate) => candidate.provider_id === binding.current.provider_id)?.display_name ?? binding.current.provider_id;
  const previousName = binding.rollback?.provider_id === "local-managed" ? "Managed local" : candidates.find((candidate) => candidate.provider_id === binding.rollback?.provider_id)?.display_name ?? binding.rollback?.provider_id;
  return <section className={styles.binding} aria-label="Current authentication binding"><div><p className={styles.eyebrow}>CURRENT AUTHENTICATION ROUTE</p><h2>{currentName}</h2><p>{binding.current.source === "INSTALLED_MANAGED_LOCAL" ? "Installed managed-local baseline" : "External provider candidate"} · provider version {binding.current.provider_version} · binding version {binding.binding_version}</p></div>
    {binding.rollback === undefined ? <span className={styles.bindingState}>No rollback target</span> : <div className={styles.rollback}><strong>{binding.rollback.eligible ? "Rollback eligible at snapshot" : "Rollback unavailable at snapshot"}</strong><span>{previousName} · version {binding.rollback.provider_version}</span><small>Window ends {formatTimestamp(binding.rollback.expires_at)}</small><small>Snapshot {formatTimestamp(binding.observed_at)}</small></div>}</section>;
}

function formatTimestamp(value: string): string {
  return new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(new Date(value)) + " UTC";
}
function ProviderDetails({ candidate }: { readonly candidate: Candidate }) {
  const config = candidate.configuration;
  const directory = config.directory;
  return <><p className={styles.eyebrow}>CONFIGURATION DETAILS</p><h2>{candidate.display_name}</h2><dl className={styles.details}>{[
    ["Provider ID", candidate.provider_id], ["Protocol", profileLabel(config.identity_profile)],
    ...(directory === undefined ? [["Issuer / authority", config.authority_url], ["Relying party", config.relying_party_id], ["Callback", config.callback_url], ["Group claim", config.group_claim], ["Required ACR", config.required_acr], ["Required AMR", config.required_amr?.join(", ")]] : [
      ["Directory endpoint", directory.endpoint], ["TLS mode", directory.transport_mode], ["Certificate name", directory.server_name],
      ["Base DN", directory.base_dn], ["Login attribute", directory.login_attribute], ["User object class", directory.user_object_class],
      ["Stable identity", directory.stable_id_kind], ["Group strategy", directory.group_strategy],
      ["Maximum groups", String(directory.maximum_groups)], ["Timeout", `${directory.operation_timeout_seconds} seconds`],
    ]), ["Stable external group", config.external_group_id],
    ["Assurance policy", config.assurance_policy], ["MFA profile", config.mfa_profile],
    ["Public trust reference", config.public_trust_reference], ["Credential reference", config.credential_reference ?? "None configured"], ["Last updated", candidate.updated_at],
  ].map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value ?? "Not applicable"}</dd></div>)}</dl><p className={styles.muted}>References are metadata, not credential material. Provider URLs are shown as text only.</p></>;
}

function profileLabel(profile: Candidate["configuration"]["identity_profile"] | BindingState["current"]["identity_profile"]): string {
  if (profile === "oidc_v1") return "OpenID Connect";
  if (profile === "saml_brokered_v1") return "SAML 2.0 via broker";
  if (profile === "ldap_v1") return "LDAP over TLS";
  return "Managed local";
}
