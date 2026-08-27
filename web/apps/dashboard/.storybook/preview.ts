import type { Preview } from "@storybook/react-vite";
import "@pqcscan/design-tokens/tokens.css";
import "../src/global.css";

const preview: Preview = {
  parameters: {
    layout: "centered",
    controls: { expanded: true },
    a11y: { test: "error" },
    backgrounds: {
      default: "dark",
      values: [
        { name: "dark", value: "#07111f" },
        { name: "light", value: "#f2f5f8" },
      ],
    },
  },
};

export default preview;
