"use strict";

const form = document.querySelector("#scan-form");
const singleTab = document.querySelector("#single-tab");
const batchTab = document.querySelector("#batch-tab");
const singleMode = document.querySelector("#single-mode");
const batchMode = document.querySelector("#batch-mode");
const linkInput = document.querySelector("#link-input");
const batchInput = document.querySelector("#batch-input");
const formError = document.querySelector("#form-error");
const singleResult = document.querySelector("#single-result");
const batchResult = document.querySelector("#batch-result");
const submitLabel = form.querySelector(".analyze-button span");
let activeMode = "single";

function setMode(mode) {
  activeMode = mode;
  const isSingle = mode === "single";
  singleTab.classList.toggle("active", isSingle);
  singleTab.setAttribute("aria-selected", String(isSingle));
  batchTab.classList.toggle("active", !isSingle);
  batchTab.setAttribute("aria-selected", String(!isSingle));
  singleMode.hidden = !isSingle;
  batchMode.hidden = isSingle;
  submitLabel.textContent = isSingle ? "Check this link" : "Check these links";
  formError.hidden = true;
  singleResult.hidden = true;
  batchResult.hidden = true;
}

function showError(message) {
  formError.textContent = message;
  formError.hidden = false;
}

function renderSingle(result) {
  const overview = document.querySelector("#result-overview");
  const gauge = document.querySelector("#risk-gauge");
  overview.dataset.level = result.level;
  gauge.dataset.level = result.level;
  document.querySelector("#risk-score").textContent = result.riskScore;
  document.querySelector("#result-title").textContent = result.level === "high"
    ? "Several warning signs"
    : result.level === "caution"
      ? "Review before opening"
      : "No obvious warning signs";
  document.querySelector("#result-summary").textContent = result.summary;
  document.querySelector("#anatomy-domain").textContent = result.hostname;
  document.querySelector("#anatomy-protocol").textContent = result.protocol;
  document.querySelector("#anatomy-port").textContent = result.port;
  document.querySelector("#anatomy-path").textContent = result.path;

  const findings = document.querySelector("#finding-list");
  findings.replaceChildren();
  const messages = result.findings.length
    ? result.findings
    : [{ severity: "low", message: "No common warning patterns were detected in this URL." }];
  for (const finding of messages) {
    const item = document.createElement("li");
    item.dataset.severity = finding.severity;
    item.textContent = finding.message;
    findings.append(item);
  }

  document.querySelector("#next-step").textContent = result.level === "low"
    ? "Still verify the domain before signing in. Unexpected messages should be confirmed with the sender another way."
    : "Do not enter passwords, payment details, or verification codes. Visit the service using its official app or a saved bookmark.";
  singleResult.hidden = false;
}

function renderBatch(results) {
  const list = document.querySelector("#batch-list");
  list.replaceChildren();
  document.querySelector("#batch-count").textContent = `${results.length} ${results.length === 1 ? "link" : "links"} checked`;

  for (const result of results) {
    const row = document.createElement("article");
    row.className = "batch-row";
    const address = document.createElement("span");
    address.className = "batch-link";
    address.textContent = result.hostname || result.input;
    address.title = result.displayUrl || result.input;
    const state = document.createElement("span");
    state.className = "batch-state";
    state.dataset.level = result.level;
    state.textContent = result.level === "invalid"
      ? result.error
      : `${result.riskScore}/100 - ${result.level === "high" ? "HIGH RISK SIGNALS" : result.level === "caution" ? "REVIEW" : "NO OBVIOUS FLAGS"}`;
    row.append(address, state);
    list.append(row);
  }
  batchResult.hidden = false;
}

singleTab.addEventListener("click", () => setMode("single"));
batchTab.addEventListener("click", () => setMode("batch"));

document.querySelector("#paste-button").addEventListener("click", async () => {
  formError.hidden = true;
  try {
    linkInput.value = (await navigator.clipboard.readText()).trim();
    linkInput.focus();
  } catch {
    showError("Clipboard access was denied. Paste the link into the box with Ctrl+V.");
  }
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  formError.hidden = true;
  singleResult.hidden = true;
  batchResult.hidden = true;

  try {
    if (activeMode === "single") {
      renderSingle(window.VeraLinkScanner.analyzeLink(linkInput.value));
    } else {
      renderBatch(window.VeraLinkScanner.analyzeBatch(batchInput.value));
    }
  } catch (error) {
    showError(error.message || "We could not inspect that link.");
  }
});
