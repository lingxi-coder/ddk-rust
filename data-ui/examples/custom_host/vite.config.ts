import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The host uses the React renderer in the DDK checkout. ADK_SURFACE_ROOT can point to another copy.
const surface = resolve(process.env.ADK_SURFACE_ROOT ?? resolve(__dirname, "../../../data-surface"));

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: [
      { find: "@zavora-ai/adk-surface-react/tokens.css", replacement: resolve(surface, "web/src/styles/tokens.css") },
      { find: "@zavora-ai/adk-surface-react", replacement: resolve(surface, "react/src/index.ts") },
      { find: "@zavora-ai/adk-ui-react/style.css", replacement: resolve(__dirname, "../../packages/adk-ui-react/src/styles.css") },
      { find: "@zavora-ai/adk-ui-react", replacement: resolve(__dirname, "../../packages/adk-ui-react/src/index.ts") },
    ],
    // One React for the host, the home's renderer and adk-ui's renderers.
    dedupe: ["react", "react-dom", "recharts", "three"],
  },
  server: { fs: { allow: [surface, resolve(__dirname, "../..")] } },
});
