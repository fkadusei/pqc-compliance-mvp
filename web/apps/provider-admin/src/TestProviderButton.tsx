import { type FormEvent, useEffect, useRef, useState } from "react";
import { ActionButton } from "@pqcscan/ui";
import { ProviderAPIError, type Candidate, type ProviderRepository } from "./api";

export function TestProviderButton({ candidate, repository, onTested }: { readonly candidate: Candidate; readonly repository: ProviderRepository; readonly onTested?: (candidate: Candidate) => void }) {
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
  async function testDirectory(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || repository.testDirectory === undefined) return;
    const form = event.currentTarget;
    const login = form.elements.namedItem("directory-login") as HTMLInputElement | null;
    const password = form.elements.namedItem("directory-password") as HTMLInputElement | null;
    if (login === null || password === null) return;
    let loginValue = login.value, passwordValue = password.value;
    password.value = "";
    const controller = new AbortController(); request.current = controller; setBusy(true); setError("");
    try {
      const tested = await repository.testDirectory(candidate, loginValue, passwordValue, controller.signal);
      if (!controller.signal.aborted) { login.value = ""; setBusy(false); onTested?.(tested); }
    } catch (cause) {
      if (!controller.signal.aborted) {
        setBusy(false);
        setError(cause instanceof ProviderAPIError && cause.status === 401 ? "The directory credentials or configured membership could not be verified." :
          cause instanceof ProviderAPIError && cause.status === 409 ? "The candidate or one-use test changed. Refresh and try again." :
            "The directory test is temporarily unavailable. No credential was retained.");
      }
    } finally { passwordValue = ""; loginValue = ""; }
  }
  if (directory) return <section aria-label="Test identity provider">
    <h2>Test LDAP candidate</h2>
    <p>This one-time test verifies the configured directory identity and stable group. The password is never saved or logged.</p>
    <form autoComplete="off" onSubmit={(event) => { void testDirectory(event); }}>
      <label>Directory username<input name="directory-login" required maxLength={256} autoComplete="off" autoCapitalize="none" spellCheck={false} disabled={busy} /></label>
      <label>Directory password<input name="directory-password" type="password" required maxLength={1024} autoComplete="off" disabled={busy} /></label>
      <ActionButton type="submit" isDisabled={busy || repository.testDirectory === undefined || !["DRAFT", "STAGED", "TESTED"].includes(candidate.state)}>{busy ? "Testing LDAP…" : "Test LDAP connection"}</ActionButton>
    </form>
    <p>{repository.mode === "fixture" ? "Synthetic preview: this exercises the UI transition without contacting a directory." : "A successful test records only stable identity/group proof and leaves the provider inactive."}</p>
    {error !== "" && <p role="alert">{error}</p>}
  </section>;
  return <section aria-label="Test identity provider">
    <ActionButton isDisabled={busy || repository.startTest === undefined || !["DRAFT", "STAGED", "TESTED"].includes(candidate.state)} onPress={() => { void start(); }}>{busy ? "Starting sign-in…" : "Test Provider"}</ActionButton>
    <p>{repository.mode === "fixture" ? "Provider testing requires the authenticated local environment. This preview does not simulate successful authentication." : "You will sign in through this provider. A successful test leaves it inactive."}</p>
    {error !== "" && <p role="alert">{error}</p>}
  </section>;
}
