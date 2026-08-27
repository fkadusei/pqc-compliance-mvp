import type { Meta, StoryObj } from "@storybook/react-vite";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { createFixtureDashboardRepository } from "@pqcscan/test-fixtures";
import { App } from "./App";

const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
const repository = createFixtureDashboardRepository();

const meta = {
  title: "PQCScan/Dashboard foundation",
  component: App,
  parameters: { layout: "fullscreen" },
  args: { repository },
  decorators: [(Story) => <QueryClientProvider client={queryClient}><MemoryRouter><Story /></MemoryRouter></QueryClientProvider>],
} satisfies Meta<typeof App>;

export default meta;
type Story = StoryObj<typeof meta>;

export const SyntheticOverview: Story = {};
