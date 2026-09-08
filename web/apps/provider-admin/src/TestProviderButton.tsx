import { useEffect, useRef, useState } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type Candidate, type ProviderRepository } from "./api";

export function TestProviderButton({ candidate, repository }: { readonly candidate: Candidate; readonly repository: ProviderRepository }) {
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => () => request.current?.abort(), [repository, candidate]);
  const directory = candidate.configuration.identity_profile === "ldap_v1";
  async function start() {
    if (busy || directory || repository.startTest === undefined) return;
    const controller = new AbortController(); request.current = controller; setBusy(true); setError("");
    try {
      const destination = await repository.startTest(candidate, controller.signal);
      if (!controller.signal.aborted) window.location.assign(destination);
    } catch (cause) {
      if (!controller.signal.aborted) {
        setBusy(false);
        setError(cause instanceof ProviderAPIError && [401, 403].includes(cause.status) ? "Sign in again or check your permission to test this provider." : "The test could not start. Refresh the provider and try again.");
      }
    }
  }
  return <section aria-label="Test identity provider">
    <ActionButton isDisabled={busy || directory || repository.startTest === undefined || !["DRAFT", "STAGED", "TESTED"].includes(candidate.state)} onPress={() => { void start(); }}>{busy ? "Starting sign-in…" : directory ? "LDAP test flow pending" : "Test Provider"}</ActionButton>
    <p>{directory ? "The LDAP candidate is safely stored but cannot be tested or enabled until the private password ceremony is connected to the qualified adapter." : repository.mode === "fixture" ? "Provider testing requires the authenticated local environment. This preview does not simulate successful authentication." : "You will sign in through this provider. A successful test leaves it inactive."}</p>
    {error !== "" && <p role="alert">{error}</p>}
  </section>;
}
