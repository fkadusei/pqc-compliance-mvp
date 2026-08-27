import type { Meta, StoryObj } from "@storybook/react-vite";
import { MemoryRouter } from "react-router";
import { App } from "./App";

const meta = {
  title: "PQCScan/Dashboard foundation",
  component: App,
  parameters: { layout: "fullscreen" },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof App>;

export default meta;
type Story = StoryObj<typeof meta>;

export const SyntheticOverview: Story = {};
