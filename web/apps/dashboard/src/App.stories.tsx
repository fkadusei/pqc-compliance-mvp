import type { Meta, StoryObj } from "@storybook/react-vite";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { createFixtureDashboardRepository } from "@pqcscan/test-fixtures";
import { App } from "./App";

const repository = createFixtureDashboardRepository();

const meta = {
  title: "PQCScan/Dashboard foundation",
  component: App,
  parameters: { layout: "fullscreen" },
  args: { repository, initialTheme: "dark" },
  decorators: [(Story, context) => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    const route = typeof context.parameters["route"] === "string" ? context.parameters["route"] : "/";
    return <QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[route]}><Story /></MemoryRouter></QueryClientProvider>;
  }],
} satisfies Meta<typeof App>;

export default meta;
type Story = StoryObj<typeof meta>;

export const DarkPortfolio: Story = {};

export const LightPortfolio: Story = { args: { initialTheme: "light" } };

export const HighContrastPortfolio: Story = { args: { initialTheme: "contrast" } };

export const AssetAlgorithmDetail: Story = { parameters: { route: "/assets/payments-api" } };

export const EmptyPortfolio: Story = { args: { repository: createFixtureDashboardRepository({ scenario: "empty" }) } };

export const DashboardUnavailable: Story = { args: { repository: createFixtureDashboardRepository({ scenario: "unavailable" }) } };

export const SessionUnavailable: Story = { args: { repository: createFixtureDashboardRepository({ scenario: "unauthenticated" }) } };
