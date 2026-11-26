import { defineConfig } from "tsdown";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm"],
  clean: true,
  deps: {
    alwaysBundle: [/^@komisar\//],
    onlyBundle: false,
  },
  banner: { js: "#!/usr/bin/env node" },
});
