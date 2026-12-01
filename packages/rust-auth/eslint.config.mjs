// Flat ESLint configuration for the @bymax-one/rust-auth source.
//
// Mirrors the nest-auth ESLint-as-error posture: the typescript-eslint recommended
// rules plus eslint-plugin-security run over the kept TypeScript layers
// (src/shared, src/client, src/react, src/nextjs). The generated src/shared/*.types.ts
// files are produced by ts-rs and are checked for drift, not for style, so they are
// linted with the same rules but never hand-edited.
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import security from "eslint-plugin-security";

export default tseslint.config(
  {
    // Build output, the bundled WASM glue, and dependencies are never linted.
    ignores: ["dist/**", "wasm/**", "node_modules/**", "docs-api/**"],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  security.configs.recommended,
);
