import test from "node:test";
import assert from "node:assert/strict";
import { inspectPublicUrl, analyzePublicUrl } from "../lib/domain.mjs";
import { getPiApiBase, resolvePortalNetwork } from "../lib/portal-contract.mjs";
test("public URL input is normalized without fetching",()=>{const r=inspectPublicUrl("https://Example.com/path#fragment");assert.equal(r.ok,true);assert.equal(r.host,"example.com");assert.equal(r.fetchPerformed,false);assert.equal(r.dnsLookupPerformed,false);});
test("local and private or reserved targets are rejected",()=>{for(const u of ["http://localhost","http://127.0.0.1","http://10.0.0.2","http://192.168.1.2","http://169.254.1.1","http://service.internal","http://192.0.2.10","http://203.0.113.8","http://[::1]","http://[fc00::1]","http://[2001:db8::1]"])assert.equal(inspectPublicUrl(u).ok,false,u);});
test("unsafe protocols and embedded credentials are rejected",()=>{assert.equal(inspectPublicUrl("file:///etc/passwd").ok,false);assert.equal(inspectPublicUrl("https://user:pass@example.com").ok,false);});
test("HTTP, IDN and nonstandard ports are review signals, not verdicts",()=>{const r=analyzePublicUrl("http://xn--e1afmkfd.example:8080/path");assert.equal(r.status,"review_required");assert.ok(r.warnings.some(x=>x.code==="insecure_http"));assert.ok(r.warnings.some(x=>x.code==="internationalized_hostname"));assert.ok(r.warnings.some(x=>x.code==="non_standard_port"));});
test("known shorteners and long subdomains are review signals",()=>{const s=analyzePublicUrl("https://bit.ly/example");assert.ok(s.warnings.some(x=>x.code==="url_shortener"));const l=analyzePublicUrl("https://a.b.c.d.example.com");assert.ok(l.warnings.some(x=>x.code==="many_subdomain_labels"));});
test("redirect and tracking parameters are identified without exposing their values",()=>{const r=analyzePublicUrl("https://example.com/login?next=https%3A%2F%2Fevil.example&utm_source=mail&token=SUPER_SECRET#fragment");assert.equal(r.status,"review_required");assert.deepEqual(r.redirectQueryKeys,["next"]);assert.deepEqual(r.trackingQueryKeys,["utm_source"]);assert.deepEqual(r.sensitiveQueryKeys,["token"]);const s=JSON.stringify(r);assert.equal(s.includes("SUPER_SECRET"),false);assert.equal(s.includes("evil.example"),false);assert.equal(r.fetchPerformed,false);});
test("ordinary HTTPS URLs receive no security verdict",()=>{const r=analyzePublicUrl("https://example.com/path");assert.equal(r.status,"structure_only");assert.equal(r.verdict,"no_security_verdict");assert.equal(r.warnings.length,0);});
test("network endpoints are isolated",()=>{assert.equal(getPiApiBase("testnet",{PI_MAINNET_API_BASE_URL:"https://main",PI_TESTNET_API_BASE_URL:"https://test"}),"https://test");assert.equal(getPiApiBase("testnet",{PI_MAINNET_API_BASE_URL:"https://main"}),null);});


test("portal network selection is explicit and never defaults to Mainnet",()=>{
  assert.equal(resolvePortalNetwork({PORTAL_NETWORK:"mainnet"}),"mainnet");
  assert.equal(resolvePortalNetwork({PORTAL_NETWORK:"testnet"}),"testnet");
  assert.equal(resolvePortalNetwork({PORTAL_NETWORK:" TESTNET "}),"testnet");
  assert.equal(resolvePortalNetwork({}),"unconfigured");
  assert.equal(resolvePortalNetwork({PORTAL_NETWORK:"sandbox"}),"unconfigured");
});
