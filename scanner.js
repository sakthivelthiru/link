"use strict";

const shortenerHosts = new Set([
  "bit.ly",
  "cutt.ly",
  "is.gd",
  "ow.ly",
  "rebrand.ly",
  "shorturl.at",
  "t.co",
  "tinyurl.com"
]);

const credentialWords = /\b(login|log-in|signin|sign-in|verify|verification|account|secure|security|wallet|password|billing|support)\b/i;
const dangerousDownload = /\.(exe|scr|msi|bat|cmd|ps1|apk)(?:$|[?#])/i;

function isIpAddress(hostname) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || /^\[[\da-f:]+\]$/i.test(hostname);
}

function analyzeLink(value) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error("Paste a link to inspect.");
  }

  const input = value.trim();
  if (input.length > 2048 || /[\u0000-\u0020\u007f]/.test(input)) {
    throw new Error("Enter one complete link with no spaces (maximum 2,048 characters).");
  }

  const candidate = /^[a-z][a-z\d+.-]*:/i.test(input) ? input : `https://${input}`;
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error("That does not look like a valid web link.");
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only web links beginning with http:// or https:// can be checked.");
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || (!hostname.includes(".") && hostname !== "localhost" && !isIpAddress(hostname))) {
    throw new Error("Enter a full website address, such as example.com.");
  }

  const findings = [];
  let riskScore = 0;
  const addFinding = (points, severity, message) => {
    riskScore += points;
    findings.push({ severity, message });
  };

  if (url.username || url.password) {
    addFinding(45, "strong", "The address contains login details before the domain, a common way to disguise the real destination.");
  }
  if (url.protocol === "http:") {
    addFinding(20, "caution", "This link does not use an encrypted HTTPS connection.");
  }
  if (/(^|\.)xn--/i.test(hostname)) {
    addFinding(25, "strong", "The domain uses encoded international characters that can resemble other letters.");
  }
  if (isIpAddress(hostname)) {
    addFinding(25, "caution", "The destination is a raw IP address rather than a recognizable domain name.");
  }
  if ([...shortenerHosts].some((host) => hostname === host || hostname.endsWith(`.${host}`))) {
    addFinding(15, "caution", "This is a shortened link, so its final destination is hidden in the address.");
  }
  if (credentialWords.test(hostname)) {
    addFinding(16, "caution", "The domain contains sign-in or account wording. Check that it is the organization's exact official domain.");
  }
  if (hostname.split(".").length >= 5) {
    addFinding(10, "caution", "The address has several subdomain levels. Read the domain from right to left to identify its owner.");
  }
  if (hostname.length > 35 && /[\d-]/.test(hostname)) {
    addFinding(10, "caution", "The domain is unusually long and combines digits or hyphens.");
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    addFinding(10, "caution", "The link uses a non-standard web port.");
  }
  if (dangerousDownload.test(url.pathname)) {
    addFinding(20, "strong", "The link points to a file type that can run software on your device.");
  }

  riskScore = Math.min(riskScore, 100);
  const level = riskScore >= 40 ? "high" : riskScore >= 15 ? "caution" : "low";
  const summary = level === "high"
    ? "Several warning signs were found. Do not enter personal or payment information."
    : level === "caution"
      ? "Review the details before opening this link, especially if it arrived unexpectedly."
      : "No common URL warning signs were found. This does not confirm the site is safe.";

  const displayUrl = new URL(url.href);
  displayUrl.username = "";
  displayUrl.password = "";

  return {
    input,
    displayUrl: displayUrl.href,
    hostname,
    protocol: url.protocol.slice(0, -1).toUpperCase(),
    port: url.port || (url.protocol === "https:" ? "443 (default)" : "80 (default)"),
    path: url.pathname || "/",
    riskScore,
    level,
    summary,
    findings
  };
}

function analyzeBatch(value) {
  const links = typeof value === "string"
    ? value.split(/\r?\n/).map((link) => link.trim()).filter(Boolean)
    : [];
  if (!links.length) {
    throw new Error("Paste at least one link, with one link on each line.");
  }
  if (links.length > 10) {
    throw new Error("Batch scan is limited to 10 links at a time.");
  }

  return links.map((input) => {
    try {
      return analyzeLink(input);
    } catch (error) {
      return { input, level: "invalid", error: error.message };
    }
  });
}

const api = { analyzeLink, analyzeBatch };
if (typeof module !== "undefined" && module.exports) module.exports = api;
if (typeof window !== "undefined") window.VeraLinkScanner = api;
