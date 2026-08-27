import type { Meta, StoryObj } from "@storybook/react-vite";
import { ActionButton, StatusBadge, Surface } from "./index";

function PrimitiveGallery() {
  return (
    <div data-theme="dark" style={{ display: "grid", gap: "1rem", minWidth: "36rem", padding: "2rem", background: "var(--pqc-bg)", color: "var(--pqc-text)" }}>
      <Surface label="Posture status gallery" className="storybook-surface">
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem", padding: "1.5rem" }}>
          <StatusBadge status="RED" />
          <StatusBadge status="YELLOW" />
          <StatusBadge status="GREEN" />
          <StatusBadge status="GRAY" />
        </div>
      </Surface>
      <div style={{ display: "flex", gap: "0.75rem" }}><ActionButton>Primary action</ActionButton><ActionButton variant="quiet">Quiet action</ActionButton></div>
    </div>
  );
}

const meta = { title: "PQCScan/Accessible primitives", component: PrimitiveGallery } satisfies Meta<typeof PrimitiveGallery>;
export default meta;
type Story = StoryObj<typeof meta>;

export const AllStates: Story = {};
