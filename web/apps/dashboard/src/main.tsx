import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter } from "react-router";
import { createHTTPDashboardRepository, type DashboardRepository } from "@pqcscan/api-client";
import "@pqcscan/design-tokens/tokens.css";
import { createFixtureDashboardRepository } from "@pqcscan/test-fixtures";
import "./global.css";
import { App } from "./App";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
      staleTime: 0,
      gcTime: 5 * 60 * 1000,
    },
  },
});

const repository = selectRepository(import.meta.env.VITE_PQCSCAN_DATA_MODE);

const root = document.getElementById("root");
if (root === null) {
  throw new Error("PQCScan dashboard root is unavailable");
}

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App repository={repository} />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);

function selectRepository(mode: ImportMetaEnv["VITE_PQCSCAN_DATA_MODE"]): DashboardRepository {
  if (mode === "fixtures") return createFixtureDashboardRepository();
  if (mode === undefined || mode === "same-origin") return createHTTPDashboardRepository();
  throw new Error("Unsupported dashboard data mode");
}
