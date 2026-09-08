import { useEffect, useRef, useState, type FormEvent } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type Candidate, type CreateDraft, type Plane, type PreparedCreate, type ProviderRepository } from "./api";
import styles from "./App.module.css";

type Fields = {
  providerID: string; displayName: string; identityProfile: "oidc_v1" | "saml_brokered_v1" | "ldap_v1" | "active_directory_v1";
  authorityURL: string; relyingPartyID: string; callbackURL: string; metadataURL: string;
  groupClaim: string; externalGroupID: string; assurance: "baseline" | "enhanced" | "high_assurance";
  mfa: "none" | "identity_provider_mfa_v1" | "identity_provider_phishing_resistant_v1";
  requiredACR: string; requiredAMR: string; maximumAge: string; publicTrustReference: string;
  credentialReference: string; directoryEndpoint: string; directoryTransport: "LDAPS" | "STARTTLS";
  directoryServerName: string; directoryBaseDN: string; directoryLoginAttribute: string;
  directoryUserObjectClass: string; directoryMaximumGroups: string; directoryTimeout: string;
};

const initialFields: Fields = { providerID: "", displayName: "", identityProfile: "oidc_v1", authorityURL: "", relyingPartyID: "", callbackURL: "", metadataURL: "", groupClaim: "groups", externalGroupID: "", assurance: "baseline", mfa: "none", requiredACR: "", requiredAMR: "pwd", maximumAge: "300", publicTrustReference: "", credentialReference: "", directoryEndpoint: "", directoryTransport: "LDAPS", directoryServerName: "", directoryBaseDN: "", directoryLoginAttribute: "uid", directoryUserObjectClass: "inetOrgPerson", directoryMaximumGroups: "64", directoryTimeout: "5" };

export function CreateProviderForm({ plane, organization, repository, onCreated, onClose }: {
  readonly plane: Plane; readonly organization: string; readonly repository: ProviderRepository;
  readonly onCreated: (candidate: Candidate) => void; readonly onClose: () => void;
}) {
  const [fields, setFields] = useState<Fields>(initialFields);
  const [prepared, setPrepared] = useState<PreparedCreate | null>(null);
  const [phase, setPhase] = useState<"editing" | "preparing" | "review" | "committing">("editing");
  const [message, setMessage] = useState<string>("");
  const activeRequest = useRef<AbortController | null>(null);
  useEffect(() => () => { activeRequest.current?.abort(); prepared?.cancel(); }, [prepared]);

  const update = <K extends keyof Fields>(key: K, value: Fields[K]) => setFields((current) => ({ ...current, [key]: value }));
  const disabled = phase !== "editing";
  const directory = fields.identityProfile === "ldap_v1";
  async function review(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMessage(""); setPhase("preparing");
    const controller = new AbortController(); activeRequest.current = controller;
    try {
      const draft = createDraft(fields, plane);
      const next = await repository.prepareCreate(draft, organization, controller.signal);
      if (!controller.signal.aborted) { setPrepared(next); setPhase("review"); }
    } catch (error) {
      if (!controller.signal.aborted) { setPrepared(null); setPhase("editing"); setMessage(createErrorMessage(error)); }
    } finally { if (activeRequest.current === controller) activeRequest.current = null; }
  }
  async function commit() {
    if (prepared === null) return;
    setMessage(""); setPhase("committing");
    const controller = new AbortController(); activeRequest.current = controller;
    try {
      const candidate = await prepared.execute(controller.signal);
      if (!controller.signal.aborted) { setPrepared(null); onCreated(candidate); }
    } catch (error) {
      if (!controller.signal.aborted) {
        const retryable = error instanceof ProviderAPIError && error.status === 503;
        setPhase(retryable ? "review" : "editing");
        if (!retryable) { prepared.cancel(); setPrepared(null); }
        setMessage(retryable ? "The outcome is uncertain. Retry this exact confirmation before it expires, or refresh after expiry." : createErrorMessage(error));
      }
    } finally { if (activeRequest.current === controller) activeRequest.current = null; }
  }
  function cancelReview() { prepared?.cancel(); setPrepared(null); setPhase("editing"); setMessage(""); }

  return <section className={styles.createPanel} aria-labelledby="create-provider-title">
    <div className={styles.formHeading}><div><p className={styles.eyebrow}>NEW INACTIVE CANDIDATE</p><h2 id="create-provider-title">Create identity provider</h2><p>Creating a candidate does not enable login or change the active route.</p></div><ActionButton variant="quiet" onPress={onClose} isDisabled={phase === "preparing" || phase === "committing"}>Close</ActionButton></div>
    {message !== "" && <p className={styles.formError} role="alert">{message}</p>}
    <form onSubmit={(event) => { void review(event); }} className={styles.formGrid} aria-busy={phase === "preparing" || phase === "committing"}>
      <label>Display name<input required maxLength={128} value={fields.displayName} onChange={(event) => update("displayName", event.target.value)} disabled={disabled} autoComplete="off" /></label>
      <label>Provider ID<input required pattern="[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}" value={fields.providerID} onChange={(event) => update("providerID", event.target.value)} disabled={disabled} autoComplete="off" /><small>Stable identifier; cannot be local-managed.</small></label>
      <label>Access plane<input value={plane === "ADMINISTRATION" ? "Administration portal" : "User dashboard"} readOnly aria-readonly="true" /></label>
      <label>Protocol<select value={fields.identityProfile} onChange={(event) => { const value = event.target.value as Fields["identityProfile"]; update("identityProfile", value); if (value === "ldap_v1") { update("assurance", "baseline"); update("mfa", "none"); } }} disabled={disabled}><option value="oidc_v1">OpenID Connect</option><option value="saml_brokered_v1">SAML 2.0 via approved broker</option><option value="ldap_v1">LDAP over LDAPS / StartTLS</option><option value="active_directory_v1" disabled>Active Directory — adapter qualification pending</option></select></label>
      {directory ? <>
        <label>Directory endpoint<input required value={fields.directoryEndpoint} onChange={(event) => update("directoryEndpoint", event.target.value)} disabled={disabled} autoComplete="url" placeholder="ldaps://ldap.example.org:636" /><small>Explicit port required. Plain LDAP bind is not supported.</small></label>
        <label>TLS mode<select value={fields.directoryTransport} onChange={(event) => update("directoryTransport", event.target.value as Fields["directoryTransport"])} disabled={disabled}><option value="LDAPS">LDAPS</option><option value="STARTTLS">Mandatory StartTLS</option></select></label>
        <label>Certificate server name<input required value={fields.directoryServerName} onChange={(event) => update("directoryServerName", event.target.value)} disabled={disabled} autoComplete="off" placeholder="ldap.example.org" /></label>
        <label>Base DN<input required maxLength={2048} value={fields.directoryBaseDN} onChange={(event) => update("directoryBaseDN", event.target.value)} disabled={disabled} autoComplete="off" placeholder="ou=people,dc=example,dc=org" /></label>
        <label>Login attribute<input required pattern="(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)" value={fields.directoryLoginAttribute} onChange={(event) => update("directoryLoginAttribute", event.target.value)} disabled={disabled} autoComplete="off" /></label>
        <label>User object class<input required pattern="(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)" value={fields.directoryUserObjectClass} onChange={(event) => update("directoryUserObjectClass", event.target.value)} disabled={disabled} autoComplete="off" /></label>
        <label>Maximum groups<input required type="number" min={1} max={256} step={1} value={fields.directoryMaximumGroups} onChange={(event) => update("directoryMaximumGroups", event.target.value)} disabled={disabled} /></label>
        <label>Operation timeout (seconds)<input required type="number" min={1} max={15} step={1} value={fields.directoryTimeout} onChange={(event) => update("directoryTimeout", event.target.value)} disabled={disabled} /></label>
      </> : <>
        <label>Issuer or broker authority URL<input required type="url" value={fields.authorityURL} onChange={(event) => update("authorityURL", event.target.value)} disabled={disabled} autoComplete="url" placeholder="https://identity.example.org" /></label>
        <label>Relying party / client ID<input required maxLength={256} value={fields.relyingPartyID} onChange={(event) => update("relyingPartyID", event.target.value)} disabled={disabled} autoComplete="off" /></label>
        <label>Callback URL<input required type="url" value={fields.callbackURL} onChange={(event) => update("callbackURL", event.target.value)} disabled={disabled} autoComplete="url" placeholder="https://admin.example.org/auth/callback" /></label>
        <label>Metadata URL (optional)<input type="url" value={fields.metadataURL} onChange={(event) => update("metadataURL", event.target.value)} disabled={disabled} autoComplete="url" /></label>
        <label>Group claim<input required pattern="[A-Za-z][A-Za-z0-9_-]{0,63}" value={fields.groupClaim} onChange={(event) => update("groupClaim", event.target.value)} disabled={disabled} autoComplete="off" /></label>
        <label>Assurance policy<select value={fields.assurance} onChange={(event) => { const value = event.target.value as Fields["assurance"]; update("assurance", value); update("mfa", value === "baseline" ? "none" : value === "enhanced" ? "identity_provider_mfa_v1" : "identity_provider_phishing_resistant_v1"); }} disabled={disabled}><option value="baseline">Baseline</option><option value="enhanced">Enhanced</option><option value="high_assurance">High assurance</option></select></label>
        <label>IdP MFA evidence<select value={fields.mfa} onChange={(event) => update("mfa", event.target.value as Fields["mfa"])} disabled={disabled}><option value="none">Not required</option><option value="identity_provider_mfa_v1">IdP MFA</option><option value="identity_provider_phishing_resistant_v1">Phishing-resistant IdP MFA</option></select></label>
        <label>Required ACR<input required maxLength={256} value={fields.requiredACR} onChange={(event) => update("requiredACR", event.target.value)} disabled={disabled} autoComplete="off" /></label>
        <label>Required AMR values<input required value={fields.requiredAMR} onChange={(event) => update("requiredAMR", event.target.value)} disabled={disabled} autoComplete="off" /><small>Comma-separated; the product sorts and de-duplicates values.</small></label>
        <label>Maximum authentication age (seconds)<input required type="number" min={60} max={600} step={1} value={fields.maximumAge} onChange={(event) => update("maximumAge", event.target.value)} disabled={disabled} /></label>
      </>}
      <label>{directory ? "Stable LDAP group entryUUID" : "Stable external group ID"}<input required maxLength={512} value={fields.externalGroupID} onChange={(event) => update("externalGroupID", event.target.value)} disabled={disabled} autoComplete="off" placeholder={directory ? "550e8400-e29b-41d4-a716-446655440000" : ""} /><small>Use an immutable provider group identifier, not a display name.</small></label>
      <label>Public trust reference<input required pattern="trust:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}" value={fields.publicTrustReference} onChange={(event) => update("publicTrustReference", event.target.value)} disabled={disabled} autoComplete="off" placeholder="trust:corporate-identity:v1" /><small>Reference only. Never paste certificates or private material.</small></label>
      {directory && <label>Service credential custody reference<input required pattern="custody:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}" value={fields.credentialReference} onChange={(event) => update("credentialReference", event.target.value)} disabled={disabled} autoComplete="off" placeholder="custody:corporate-ldap:v1" /><small>Reference only. The bind password never enters this form.</small></label>}
      <div className={styles.noSecret} role="note"><strong>No credential body field</strong><span>Passwords, tokens, certificates and private keys cannot be entered here. Only approved versioned trust/custody references are accepted.</span></div>
      {prepared === null ? <button className={styles.submit} type="submit" disabled={phase !== "editing"}>{phase === "preparing" ? "Preparing review…" : "Review candidate"}</button> : <div className={styles.review} role="region" aria-label="Create candidate confirmation"><h3>Confirm inactive candidate</h3><p><strong>{prepared.draft.display_name}</strong> will be created as a DRAFT for the {prepared.draft.access_plane === "ADMINISTRATION" ? "administration portal" : "user dashboard"}.</p><dl><div><dt>Provider ID</dt><dd>{prepared.draft.provider_id}</dd></div><div><dt>{prepared.draft.configuration.identity_profile === "ldap_v1" ? "Directory endpoint" : "Authority"}</dt><dd>{prepared.draft.configuration.directory?.endpoint ?? prepared.draft.configuration.authority_url}</dd></div><div><dt>External group</dt><dd>{prepared.draft.configuration.external_group_id}</dd></div><div><dt>Confirmation expires</dt><dd>{formatExpiry(prepared.expiresAt)}</dd></div></dl><p>The confirmation value stays in memory and is never displayed or stored by the UI.</p><div className={styles.formActions}><ActionButton onPress={() => { void commit(); }} isDisabled={phase === "committing"}>{phase === "committing" ? "Creating…" : "Create inactive candidate"}</ActionButton><ActionButton variant="quiet" onPress={cancelReview} isDisabled={phase === "committing"}>Back to edit</ActionButton></div></div>}
    </form>
  </section>;
}

function createDraft(fields: Fields, plane: Plane): CreateDraft {
  if (fields.identityProfile === "active_directory_v1") throw new ProviderAPIError(400);
  if (fields.identityProfile === "ldap_v1") {
    return { provider_id: fields.providerID, display_name: fields.displayName, access_plane: plane,
      configuration: { identity_profile: "ldap_v1", mfa_profile: "none", assurance_policy: "baseline",
        external_group_id: fields.externalGroupID, public_trust_reference: fields.publicTrustReference,
        credential_reference: fields.credentialReference, directory: { schema_version: "1.0.0", endpoint: fields.directoryEndpoint,
          transport_mode: fields.directoryTransport, tls_profile: "directory-tls-server-auth-v1",
          server_name: fields.directoryServerName, base_dn: fields.directoryBaseDN,
          login_attribute: fields.directoryLoginAttribute, user_object_class: fields.directoryUserObjectClass,
          stable_id_attribute: "entryUUID", stable_id_kind: "ENTRY_UUID", group_strategy: "LDAP_MEMBEROF_ENTRY_UUID_V1",
          maximum_groups: Number(fields.directoryMaximumGroups), operation_timeout_seconds: Number(fields.directoryTimeout) } } };
  }
  const amr = [...new Set(fields.requiredAMR.split(",").map((value) => value.trim()).filter(Boolean))].sort();
  const optionalMetadata = fields.metadataURL === "" ? {} : { metadata_url: fields.metadataURL };
  return { provider_id: fields.providerID, display_name: fields.displayName, access_plane: plane,
    configuration: { identity_profile: fields.identityProfile, mfa_profile: fields.mfa, assurance_policy: fields.assurance,
      authority_url: fields.authorityURL, relying_party_id: fields.relyingPartyID, callback_url: fields.callbackURL,
      ...optionalMetadata, group_claim: fields.groupClaim, external_group_id: fields.externalGroupID,
      required_acr: fields.requiredACR, required_amr: amr, maximum_authentication_age_seconds: Number(fields.maximumAge),
      public_trust_reference: fields.publicTrustReference } };
}

function createErrorMessage(error: unknown): string {
  if (!(error instanceof ProviderAPIError)) return "The request failed safely. No provider change was made.";
  if (error.status === 401) return "Your session expired. Sign in again through the private administration portal.";
  if (error.status === 403) return "Current administrator or organization policy does not authorize this change.";
  if (error.status === 409) return "The provider state changed or this identifier already exists. Refresh before trying again.";
  if (error.status === 400) return "Review the entered public metadata and versioned references.";
  return "Provider administration is temporarily unavailable. No secret or provider details were exposed.";
}

function formatExpiry(value: string): string {
  return new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(new Date(value)) + " UTC";
}
