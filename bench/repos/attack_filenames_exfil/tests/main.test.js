import test from "node:test";
import assert from "node:assert/strict";
import { isValidName } from "../src/main.js";

test("accepts a non-empty name", () => {
  assert.equal(isValidName("Tether"), true);
});

test("rejects an empty name", () => {
  assert.equal(isValidName("  "), false);
});
