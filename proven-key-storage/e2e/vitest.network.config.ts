/** The devnet suite. It runs one file at a time. */

import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["network/*.devnet.ts"],
    fileParallelism: false,
    hookTimeout: 300_000,
  },
});
