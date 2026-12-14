import test from "node:test";
import assert from "node:assert/strict";
import { inspectPublicUrl } from "../lib/domain.mjs";
import { getPiApiBase } from "../lib/portal-contract.mjs";

test("public URL input is normalized without fetching", () => {
  const result = inspectPublicUrl("https://Example.com/path#fragment");
  assert.equal(result.ok, true);
  assert.equal(result.host, "example.com");
  assert.equal(result.fetchPerformed, false);
});
test("local and private targets are rejected", () => {
  for (const url of ["http://localhost", "http://127.0.0.1", "http://10.0.0.2", "http://192.168.1.2", "http://169.254.1.1", "http://service.internal"]) {
    assert.equal(inspectPublicUrl(url).ok, false, url);
  }
});
test("unsafe protocols and embedded credentials are rejected", () => {
  assert.equal(inspectPublicUrl("file:///etc/passwd").ok, false);
  assert.equal(inspectPublicUrl("https://user:pass@example.com").ok, false);
});
test("network endpoints are isolated", () => {
  assert.equal(getPiApiBase("testnet", { PI_MAINNET_API_BASE_URL:"https://main", PI_TESTNET_API_BASE_URL:"https://test" }), "https://test");
  assert.equal(getPiApiBase("testnet", { PI_MAINNET_API_BASE_URL:"https://main" }), null);
});
