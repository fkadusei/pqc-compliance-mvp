import { createContext, useContext, type ReactNode } from "react";
import type { DashboardRepository } from "@pqcscan/api-client";

const DashboardContext = createContext<DashboardRepository | null>(null);

export function DashboardRepositoryProvider({ repository, children }: { readonly repository: DashboardRepository; readonly children: ReactNode }) {
  return <DashboardContext.Provider value={repository}>{children}</DashboardContext.Provider>;
}

export function useDashboardRepository(): DashboardRepository {
  const repository = useContext(DashboardContext);
  if (repository === null) throw new Error("Dashboard repository is unavailable");
  return repository;
}
