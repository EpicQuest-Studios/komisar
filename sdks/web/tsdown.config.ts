import { defineConfig } from "tsdown";

export default defineConfig({
  entry: { komisar: "src/index.ts" },
  format: ["esm"],
  clean: true,
  minify: true,
});
