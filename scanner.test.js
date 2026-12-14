"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { analyzeBatch, analyzeLink } = require("./scanner.js");

test("a plain HTTPS address reports no common URL warning signs", () => {
  const result = analyzeLink("https://example.com/account");
  assert.equal(result.level, "low");
  assert.equal(result.riskScore, 0);
  assert.equal(result.hostname, "example.com");
  assert.match(result.summary, /does not confirm the site is safe/);
});

test("HTTP and shortened links are clearly marked for review", () => {
  const result = analyzeLink("http://bit.ly/abc123");
  assert.equal(result.level, "caution");
  assert.ok(result.findings.some((finding) => /encrypted HTTPS/.test(finding.message)));
  assert.ok(result.findings.some((finding) => /shortened link/.test(finding.message)));
});

test("userinfo and executable downloads produce strong warnings", () => {
  const result = analyzeLink("https://user:pass@example.com/download.exe");
  assert.equal(result.level, "high");
  assert.equal(new URL(result.displayUrl).username, "");
  assert.ok(result.findings.some((finding) => finding.severity === "strong"));
});

test("non-web protocols and incomplete hostnames are rejected", () => {
  assert.throws(() => analyzeLink("javascript:alert(1)"), /Only web links/);
  assert.throws(() => analyzeLink("not-a-domain"), /full website address/);
});

test("batch mode checks links separately and limits scans to ten", () => {
  const results = analyzeBatch("https://example.com\nnot-a-domain\nhttp://example.org");
  assert.equal(results.length, 3);
  assert.equal(results[0].level, "low");
  assert.equal(results[1].level, "invalid");
  assert.equal(results[2].level, "caution");
  assert.throws(() => analyzeBatch(Array.from({ length: 11 }, (_, i) => `https://site${i}.example`).join("\n")), /limited to 10/);
});
