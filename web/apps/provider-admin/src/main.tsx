import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@pqcscan/design-tokens/tokens.css";
import { ProviderAdminApp } from "./App";
import { createPrivateProviderRepository } from "./api";
import { createPreviewRepository } from "./fixtures";
import "./global.css";

const root = document.getElementById("root");
if (root === null) throw new Error("Provider administration root unavailable");
const mode: unknown = import.meta.env.VITE_PQCSCAN_PROVIDER_MODE;
if (mode !== undefined && mode !== "same-origin" && mode !== "fixtures") {
  createRoot(root).render(<main role="alert">Provider administration configuration is unavailable.</main>);
} else {
  const repository = mode === "fixtures" ? createPreviewRepository() : createPrivateProviderRepository();
  createRoot(root).render(<StrictMode><ProviderAdminApp repository={repository} /></StrictMode>);
}
