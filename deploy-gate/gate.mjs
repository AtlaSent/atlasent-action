#!/usr/bin/env node
// A deploy gate for CI. It wraps evaluate and verify, has no dependencies, and fails closed:
// the job only passes if a permit was issued for this exact commit and has been verified.
import { createHash } from "node:crypto";
import { appendFileSync, writeFileSync } from "node:fs";

const env = process.env;
const url = (env.ATLASENT_URL ?? "").replace(/\/$/, "");
const key = env.ATLASENT_KEY ?? "";

// The job's summary page, which is all most engineers see of the gate. It's replaced at each stage, so it always shows where
// things stand. It never shows the permit's token, and it can't change the outcome: a failure to write it is ignored.
const plain = (text) => String(text ?? "").replace(/[<>`]/g, "").replace(/\s+/g, " ").trim();
// A message can quote what it was given, so it's escaped before it goes into a workflow command.
const forCommand = (text) => String(text).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const NEXT_STEP = {
  obtain_approval: "Ask one of the approvers to approve it.",
  modify_request: "Change the deploy so it meets the rule, then run the job again.",
  re_evaluate: "Run the job again.",
  ask_an_administrator: "Ask an AtlaSent administrator in your organization.",
};
let waitingLines = [];
function summary(title, lines) {
  if (!env.GITHUB_STEP_SUMMARY) return;
  const who = env.GITHUB_REPOSITORY ? `AtlaSent records this request as coming from \`ci:${plain(env.GITHUB_REPOSITORY)}\`, the repository, not from a person.` : "";
  try {
    writeFileSync(env.GITHUB_STEP_SUMMARY, [`### AtlaSent: ${title}`, "", ...lines.filter(Boolean).map((l) => `${l}  `), "", who, ""].join("\n"));
  } catch {
    // The summary is for people. Whether the deploy goes ahead never depends on it.
  }
}
const fail = (message, lines = [plain(message)]) => {
  console.error(`::error::AtlaSent: ${forCommand(message)}`);
  summary("this deploy doesn't go ahead", [...lines, ...waitingLines]);
  process.exit(1);
};
if (!url || !key) fail("ATLASENT_URL and ATLASENT_KEY are required.");
// The key goes with every request, so plain http is only for this machine, where it never crosses a network. The SDKs keep the same rule.
// A refusal never shows the address, which may be holding a password.
const address = URL.canParse(url) ? new URL(url) : undefined;
if (!address || !["https:", "http:"].includes(address.protocol)) fail("ATLASENT_URL must be an https address, such as https://atlasent.example.com.");
if (address.protocol === "http:" && !(["localhost", "[::1]"].includes(address.hostname) || /^127\.\d+\.\d+\.\d+$/.test(address.hostname))) fail("ATLASENT_URL must use https, so the API key is never sent unencrypted.");
if (address.username || address.password || /[?#]/.test(url)) fail("ATLASENT_URL must not hold credentials, a query or a fragment.");
const repository = env.GITHUB_REPOSITORY;
const commit = env.GITHUB_SHA;
if (!repository || !commit) fail("GITHUB_REPOSITORY and GITHUB_SHA are required.");
// No "reviewed" here: AtlaSent reads the review from GitHub, and never takes a workflow's word for it.
const payload = { repository, commit, environment: env.ATLASENT_ENVIRONMENT ?? "production" };
if (env.ATLASENT_PLAN_SHA256) {
  if (!/^[a-f0-9]{64}$/.test(env.ATLASENT_PLAN_SHA256) || env.ATLASENT_PLAN_SHA256.length !== 64) {
    fail("The reviewed plan SHA-256 must be 64 lowercase hexadecimal characters.");
  }
  payload.plan_sha256 = env.ATLASENT_PLAN_SHA256;
}
const planLine = () => (payload.plan_sha256 ? `**Reviewed plan:** ${payload.plan_sha256.slice(0, 12)}.` : "");
const body = { action: "production.deploy", actor: { id: `ci:${repository}` }, payload };
const headers = { authorization: `Bearer ${key}`, "content-type": "application/json" };

// GitHub's own signed statement of which workflow is running, for which commit, when the job has `id-token: write`.
// AtlaSent checks it against the workflow an administrator enrolled. It's never printed, and a token GitHub
// was asked for but didn't give stops the deploy here.
async function workloadIdentity() {
  const requestUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL, requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl && !requestToken) return {};
  if (!requestUrl || !requestToken) fail("GitHub's identity token settings are incomplete, so this deploy doesn't go ahead.");
  const target = new URL(requestUrl);
  target.searchParams.set("audience", "atlasent:actor_identity.v1");
  const response = await fetch(target, { redirect: "error", headers: { authorization: `bearer ${requestToken}`, accept: "application/json" }, signal: AbortSignal.timeout(15000) }).catch(() => undefined);
  const value = response?.ok ? (await response.json().catch(() => ({}))).value : undefined;
  if (typeof value !== "string" || !value) fail("GitHub didn't issue this workflow's identity token, so this deploy doesn't go ahead.");
  console.log(`::add-mask::${value}`);
  return { "atlasent-workload-identity": value };
}

async function call(path, data, extra = {}) {
  const response = await fetch(`${url}${path}`, { method: data ? "POST" : "GET", redirect: "error", headers: { ...headers, ...extra }, ...(data ? { body: JSON.stringify(data) } : {}), signal: AbortSignal.timeout(15000) });
  return { status: response.status, json: await response.json().catch(() => ({})) };
}

try {
  const decided = await call("/v1/evaluate", body, { ...(await workloadIdentity()), "idempotency-key": "ci-"+createHash("sha256").update(JSON.stringify([payload,env.GITHUB_RUN_ID,env.GITHUB_JOB,env.GITHUB_RUN_ATTEMPT])).digest("hex") });
  if (decided.status !== 200) fail(decided.json.error?.message ?? "AtlaSent couldn't decide.");
  if (!["proceed", "wait", "stop"].includes(decided.json.outcome)) fail("AtlaSent returned an unexpected decision.");
  let permit = decided.json.permit;
  if (decided.json.outcome === "wait" && permit) fail("A waiting decision cannot supply a permit.");
  // General words, never the rule's limit: a person reads the whole reason in AtlaSent, under this ID.
  const reason = decided.json.reasons?.[0]?.detail ?? "";
  const decisionLine = decided.json.decision_id ? `**Decision:** ${plain(decided.json.decision_id)}, in AtlaSent.` : "";
  if (decided.json.outcome === "stop") {
    const fixes = (decided.json.fixes ?? []).map((f) => plain(f.description)).filter(Boolean);
    const todo = fixes.length ? fixes.join(" ") : NEXT_STEP[decided.json.next_step] ?? "Ask an AtlaSent administrator in your organization.";
    console.log(`What to do: ${todo}`);
    fail(`Stopped: ${reason}`, [`**Stopped:** ${plain(reason) || "no reason was given"}.`, `**What to do:** ${todo}`, decisionLine]);
  }
  if (decided.json.outcome === "wait") {
    const id = decided.json.approval_request_id;
    if (!id) fail(`Waiting, and nobody can approve this: ${reason}`);
    console.log(`Waiting for approval: ${forCommand(reason)}`);
    const approvers = (decided.json.approvers ?? []).map(plain).filter(Boolean);
    waitingLines = [
      `**Waiting for:** ${approvers.length ? approvers.join(", ") : "an approver the rule names"}`,
      reason && `**Why:** ${plain(reason)}`,
      `**Request:** ${plain(id)}, in AtlaSent's approval inbox.`,
      planLine(),
    ];
    summary("waiting for approval", ["This deploy can't go ahead until it's approved.", ...waitingLines]);
    const seconds = Number(env.ATLASENT_WAIT_SECONDS);
    const until = Date.now() + (Number.isFinite(seconds) && seconds > 0 ? seconds : 1800) * 1000;
    // The request is written just after the decision, from a queue, so a 404 at first only means it isn't there yet.
    const appearBy = Date.now() + 120_000;
    let seen = false;
    while (!permit) {
      if (Date.now() > until) fail("Nobody approved this in time.");
      await new Promise((resolve) => setTimeout(resolve, Number(env.ATLASENT_POLL_MS ?? 5000)));
      // A moment's network trouble during a long wait doesn't end it. The deadline still applies.
      const answer = await call(`/v1/approval-requests/${encodeURIComponent(id)}`).catch(() => undefined);
      if (!answer) continue;
      const { status, json } = answer;
      // A wrong key, a key without access or a request that's gone won't fix itself, so these don't wait out the deadline.
      if (status === 401 || status === 403) fail(json.error?.message ?? `AtlaSent refused to show this request (${status}).`);
      if (status === 404 && (seen || Date.now() > appearBy)) fail(json.error?.message ?? "This request can't be found.");
      if (status !== 200) continue;
      seen = true;
      if (["rejected", "expired", "withdrawn", "no_approver"].includes(json.state)) fail(`The request ended: ${json.state}. ${json.reject_reason ?? json.detail ?? ""}`);
      if (json.permit && json.state !== "approved") fail("A request that isn't approved cannot supply a permit.");
      if (json.state === "approved" && json.permit) {
        if (json.request_id !== id || json.decision_id !== decided.json.decision_id || json.fingerprint !== decided.json.fingerprint) fail("Approval does not match this decision.");
        permit = json.permit;
        waitingLines = [];
      }
    }
  }
  if (!permit || typeof permit.token !== "string" || !permit.token || typeof permit.permit_id !== "string" || !permit.permit_id || typeof decided.json.decision_id !== "string" || !decided.json.decision_id || typeof decided.json.fingerprint !== "string" || !decided.json.fingerprint) fail("No complete decision and permit were issued.");
  const verified = await call("/v1/verify-permit", { permit: permit.token, action: body.action, payload });
  if (verified.status !== 200 || verified.json.verified !== true || verified.json.permit_id !== permit.permit_id || verified.json.decision_id !== decided.json.decision_id || verified.json.action !== body.action || verified.json.fingerprint !== decided.json.fingerprint || verified.json.offline === true) {
    const message = verified.json.error?.message ?? "The permit couldn't be verified.";
    fail(message, [plain(message), "**Deploy step:** blocked at permit verification.", "**What to do:** Ask an AtlaSent administrator to review the refusal before requesting another deployment."]);
  }
  // The IDs go into GitHub's step outputs, one per line, so an ID that isn't plain could add an output of its own.
  if (![permit.permit_id, decided.json.decision_id].every((id) => /^[A-Za-z0-9_-]{1,100}$/.test(id))) fail("AtlaSent returned a permit or decision ID that isn't plain.");
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `permit-id=${permit.permit_id}\n${payload.plan_sha256 ? `plan-sha256=${payload.plan_sha256}\n` : ""}decision-id=${decided.json.decision_id}\n`);
  console.log(`Permit ${permit.permit_id} verified. This deploy may go ahead.`);
  summary("approved and verified", [
    `**Permit ${plain(permit.permit_id)} verified for this exact change:** commit ${plain(commit).slice(0, 12)}, to ${plain(payload.environment)}.`,
    planLine(),
    "This deploy may go ahead.",
  ]);
} catch (error) {
  fail(`AtlaSent couldn't be reached, so this deploy doesn't go ahead: ${error.message}`);
}
