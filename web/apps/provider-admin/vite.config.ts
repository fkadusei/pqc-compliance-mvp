import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: { tsconfigPaths: true },
  base: "./",
  build: { outDir: "../../dist/provider-admin", emptyOutDir: true, sourcemap: false, target: "es2022", assetsInlineLimit: 0 },
  server: { host: "127.0.0.1", port: 5176, strictPort: true },
});
