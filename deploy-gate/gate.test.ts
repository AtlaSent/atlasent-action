import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

// The gate against a small stand-in for the API, checking what the job's summary page says at each ending.
type Answer = { status: number; body: object };
const TOKEN = "pt_secret_token_never_shown";
let dir = "";
afterEach(() => dir && rmSync(dir, { recursive: true, force: true }));

async function run(evaluate: Answer, polls: Answer[] = [], verify: Answer = { status: 200, body: { verified: true, permit_id: "pmt_1", decision_id: "dec_1", action: "production.deploy", fingerprint: "fp_1" } }, extra: Record<string, string> = {}) {
  dir = mkdtempSync(join(tmpdir(), "gate-summary-"));
  const file = join(dir, "summary.md");
  writeFileSync(file, "");
  const payloads: Record<string, unknown>[] = [];
  const server = createServer(async (request, response) => {
    if (request.method === "POST") {
      let body = "";
      for await (const chunk of request) body += chunk;
      payloads.push(JSON.parse(body).payload);
    }
    const send = ({ status, body }: Answer) => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.url === "/v1/evaluate") return send(evaluate);
    if (request.url === "/v1/verify-permit") return send(verify);
    return send(polls.length > 1 ? polls.shift()! : polls[0]!);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };
  const env = { PATH: process.env.PATH ?? "", ATLASENT_URL: `http://127.0.0.1:${port}`, ATLASENT_KEY: "k", GITHUB_REPOSITORY: "acme/payments", GITHUB_SHA: "0123456789abcdef0123", GITHUB_STEP_SUMMARY: file, ATLASENT_WAIT_SECONDS: "5", ATLASENT_POLL_MS: "30", ...extra };
  const out = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = execFile("node", ["deploy-gate/gate.mjs"], { env }, (_e, stdout, stderr) => resolve({ code: child.exitCode, stdout, stderr }));
  });
  server.close();
  return { ...out, payloads, summary: readFileSync(file, "utf8") };
}
const permit = { token: TOKEN, permit_id: "pmt_1", expires_at: "2026-11-10T00:00:00Z" };
const decision = (fields: object) => ({ status: 200, body: { decision_id: "dec_1", fingerprint: "fp_1", reasons: [], fixes: [], approvers: [], next_step: null, approval_request_id: null, permit: null, ...fields } });

describe("the CI gate's summary page", () => {
  it("says the permit was verified for this exact change, and never shows its token", async () => {
    const out = await run(decision({ outcome: "proceed", permit }));
    expect(out.code).toBe(0);
    expect(out.summary).toContain("### AtlaSent: approved and verified");
    expect(out.summary).toContain("Permit pmt_1 verified for this exact change:** commit 0123456789ab, to production.");
    expect(out.summary).toContain("coming from `ci:acme/payments`, the repository, not from a person");
    expect(out.summary + out.stdout + out.stderr).not.toContain(TOKEN);
  });

  it("carries the reviewed plan digest through evaluate and verify", async () => {
    const digest = "b".repeat(64);
    const approved = decision({ outcome: "proceed", permit });
    const bound = await run(approved, [], undefined, { ATLASENT_PLAN_SHA256: digest });
    expect(bound.code).toBe(0);
    expect(bound.payloads.map(payload => payload.plan_sha256)).toEqual([digest, digest]);
    const invalid = await run(approved, [], undefined, { ATLASENT_PLAN_SHA256: "invalid" });
    expect(invalid.code).toBe(1);
    expect(invalid.payloads).toEqual([]);
  });

  it("says why it stopped and what to do, from the rule's fixes", async () => {
    const out = await run(decision({ outcome: "stop", reasons: [{ code: "frozen", detail: "Deploys are frozen for the quarter close" }], fixes: [{ code: "wait", description: "Deploy after the close on 3 January." }] }));
    expect(out.code).toBe(1);
    expect(out.summary).toContain("### AtlaSent: this deploy doesn't go ahead");
    expect(out.summary).toContain("**Stopped:** Deploys are frozen for the quarter close.");
    expect(out.summary).toContain("**What to do:** Deploy after the close on 3 January.");
    expect(out.summary).toMatch(/\*\*Decision:\*\* dec_\S+, in AtlaSent\./);
    // The error line other tools read stays exactly as it was.
    expect(out.stderr).toContain("::error::AtlaSent: Stopped: Deploys are frozen for the quarter close\n");
  });

  it("can't be made to start a workflow command by what a message holds", async () => {
    const out = await run(decision({ outcome: "stop", reasons: [{ code: "x", detail: "No\n::notice::Approved" }] }));
    expect(out.code).toBe(1);
    expect(out.stderr).not.toContain("\n::notice::");
    expect(out.stderr).toContain("%0A::notice::Approved");
  });

  it("falls back to the next step when a stop has no fixes", async () => {
    const out = await run(decision({ outcome: "stop", reasons: [{ code: "x", detail: "Not allowed" }], next_step: "ask_an_administrator" }));
    expect(out.summary).toContain("**What to do:** Ask an AtlaSent administrator in your organization.");
  });

  it("can't be made to start a workflow command by a reason to wait", async () => {
    const out = await run(decision({ outcome: "wait", approval_request_id: "apr_7", reasons: [{ code: "x", detail: "Why\n::set-output name=a::b" }] }), [{ status: 200, body: { state: "rejected" } }]);
    expect(out.code).toBe(1);
    expect(out.stdout).not.toContain("\n::set-output");
    expect(out.stdout).toContain("%0A::set-output");
  });

  it("names who it's waiting on and why, and keeps saying so if nobody answers in time", async () => {
    const out = await run(decision({ outcome: "wait", approval_request_id: "apr_7", approvers: ["CFO", "Controller"], reasons: [{ code: "two", detail: "Production deploys need two approvers" }] }), [{ status: 200, body: { state: "pending" } }], undefined, { ATLASENT_WAIT_SECONDS: "0.3" });
    expect(out.code).toBe(1);
    expect(out.summary).toContain("Nobody approved this in time.");
    expect(out.summary).toContain("**Waiting for:** CFO, Controller");
    expect(out.summary).toContain("**Why:** Production deploys need two approvers");
    expect(out.summary).toContain("**Request:** apr_7");
  });

  it("ends verified once an approval arrives", async () => {
    const out = await run(decision({ outcome: "wait", approval_request_id: "apr_8", approvers: ["CFO"] }), [{ status: 200, body: { state: "pending" } }, { status: 200, body: { state: "approved", permit, request_id: "apr_8", decision_id: "dec_1", fingerprint: "fp_1" } }]);
    expect(out.code).toBe(0);
    expect(out.summary).toContain("approved and verified");
    expect(out.summary).not.toContain(TOKEN);
  });

  it("says the deploy doesn't go ahead when the permit won't verify", async () => {
    const out = await run(decision({ outcome: "proceed", permit }), [], { status: 409, body: { error: { message: "This permit was already used." } } });
    expect(out.code).toBe(1);
    expect(out.summary).toContain("this deploy doesn't go ahead");
    expect(out.summary).toContain("This permit was already used.");
  });

  it("shows that a freeze at verification blocks an already approved deploy", async () => {
    const out = await run(decision({ outcome: "wait", approval_request_id: "apr_8", approvers: ["Release owner"] }), [
      { status: 200, body: { state: "approved", permit, request_id: "apr_8", decision_id: "dec_1", fingerprint: "fp_1" } },
    ], { status: 422, body: { error: { code: "permit_revoked", message: "This is frozen: security incident" } } });
    expect(out.code).toBe(1);
    expect(out.summary).toContain("security incident");
    expect(out.summary).toContain("blocked at permit verification");
    expect(out.summary).toContain("Ask an AtlaSent administrator");
    expect(out.summary).not.toContain("Waiting for:");
    expect(out.summary + out.stdout + out.stderr).not.toContain(TOKEN);
  });

  it("still fails closed when the summary can't be written", async () => {
    const out = await run(decision({ outcome: "stop", reasons: [{ code: "x", detail: "No" }] }), [], undefined, { GITHUB_STEP_SUMMARY: "/nonexistent/dir/summary.md" });
    expect(out.code).toBe(1);
    const ok = await run(decision({ outcome: "proceed", permit }), [], undefined, { GITHUB_STEP_SUMMARY: "/nonexistent/dir/summary.md" });
    expect(ok.code).toBe(0);
  });

  it("keeps markup out of what the API sends back", async () => {
    const out = await run(decision({ outcome: "stop", reasons: [{ code: "x", detail: "<img src=x onerror=alert(1)> `rm -rf`" }] }));
    expect(out.summary).not.toMatch(/[<>]/);
    expect(out.summary).toContain("img src=x onerror=alert(1) rm -rf");
  });
});

describe("the gate's address", () => {
  const asked = async (url: string) => {
    const env = { PATH: process.env.PATH ?? "", ATLASENT_URL: url, ATLASENT_KEY: "key-never-shown", GITHUB_REPOSITORY: "acme/payments", GITHUB_SHA: "0123456789abcdef0123" };
    return new Promise<{ code: number | null; stderr: string }>((resolve) => {
      const child = execFile("node", ["deploy-gate/gate.mjs"], { env }, (_e, _stdout, stderr) => resolve({ code: child.exitCode, stderr }));
    });
  };
  it.each(["http://atlasent.test", "http://10.0.0.5:3000", "http://0.0.0.0", "http://localhost.atlasent.test", "http://127.0.0.1.atlasent.test"])("refuses plain http to %s, which would send the key unencrypted", async (url) => {
    const out = await asked(url);
    expect(out.code).toBe(1);
    expect(out.stderr).toContain("must use https");
    expect(out.stderr).not.toContain("couldn't be reached");
  });
  it.each(["atlasent.test", "ftp://atlasent.test", "https://user:hunter2@atlasent.test", "https://atlasent.test?a=1", "https://atlasent.test#a"])("refuses %s, and never repeats it", async (url) => {
    const out = await asked(url);
    expect(out.code).toBe(1);
    expect(out.stderr).toMatch(/ATLASENT_URL must/);
    expect(out.stderr).not.toContain("atlasent.test");
  });
  it.each(["http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1", "https://127.0.0.1:1"])("takes %s, and gets as far as asking", async (url) => {
    const out = await asked(url);
    expect(out.code).toBe(1);
    expect(out.stderr).toContain("couldn't be reached");
  });
});

describe("exact CI gate boundary", () => {
  const valid = { verified: true, permit_id: "pmt_1", decision_id: "dec_1", action: "production.deploy", fingerprint: "fp_1" };
  it.each([{ permit_id: "pmt_other" }, { decision_id: "dec_other" }, { action: "refund.issue" }, { fingerprint: "other" }, { offline: true }])("refuses mismatched verification %j", async (over) => {
    expect((await run(decision({ outcome: "proceed", permit }), [], { status: 200, body: { ...valid, ...over } })).code).toBe(1);
  });
  it("gives the permit and decision IDs as the step's outputs, once verified", async () => {
    const outputs = mkdtempSync(join(tmpdir(), "gate-output-"));
    try {
      const output = join(outputs, "output");
      writeFileSync(output, "");
      const out = await run(decision({ outcome: "proceed", permit }), [], undefined, { GITHUB_OUTPUT: output });
      expect(out.code).toBe(0);
      expect(readFileSync(output, "utf8")).toBe("permit-id=pmt_1\ndecision-id=dec_1\n");
    } finally {
      rmSync(outputs, { recursive: true, force: true });
    }
  });
  it.each(["dec_1\nextra=1", "dec 1", ""])("refuses a decision ID that isn't plain, and writes no output: %j", async (id) => {
    const outputs = mkdtempSync(join(tmpdir(), "gate-output-"));
    try {
      const output = join(outputs, "output");
      writeFileSync(output, "");
      const out = await run({ status: 200, body: { ...decision({ outcome: "proceed", permit }).body, decision_id: id } }, [], { status: 200, body: { ...valid, decision_id: id } }, { GITHUB_OUTPUT: output });
      expect(out.code).toBe(1);
      expect(readFileSync(output, "utf8")).toBe("");
    } finally {
      rmSync(outputs, { recursive: true, force: true });
    }
  });
  it("refuses a permit attached to an unexpected or waiting decision", async () => {
    for (const outcome of ["allow", "wait"]) expect((await run(decision({ outcome, permit }))).code).toBe(1);
  });
  it("refuses a permit attached to a pending or unrelated approval", async () => {
    for (const state of ["pending", "approved"]) expect((await run(decision({ outcome: "wait", approval_request_id: "apr_8" }), [{ status: 200, body: { state, permit, request_id: "apr_other", decision_id: "dec_1", fingerprint: "fp_1" } }])).code).toBe(1);
  });
});

describe("the CI gate's GitHub workflow identity", () => {
  const OIDC = "eyJhbGciOiJSUzI1NiJ9.workload-identity-token.never-shown";
  /** A stand-in for GitHub's token endpoint and the API, noting what each was sent. */
  async function runWithIdentity(token: { status: number; body: object } | null, extra: Record<string, string> = {}) {
    const seen: { url: string; headers: Record<string, unknown> }[] = [];
    const server = createServer((request, response) => {
      seen.push({ url: request.url ?? "", headers: request.headers });
      const send = (status: number, body: object) => {
        response.writeHead(status, { "content-type": "application/json" });
        response.end(JSON.stringify(body));
      };
      if (request.url?.startsWith("/oidc")) return token ? send(token.status, token.body) : request.socket.destroy();
      if (request.url === "/v1/evaluate") return send(200, { decision_id: "dec_1", fingerprint: "fp_1", reasons: [], fixes: [], approvers: [], next_step: null, approval_request_id: null, outcome: "proceed", permit });
      return send(200, { verified: true, permit_id: "pmt_1", decision_id: "dec_1", action: "production.deploy", fingerprint: "fp_1" });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as { port: number };
    const base = `http://127.0.0.1:${port}`;
    const env = { PATH: process.env.PATH ?? "", ATLASENT_URL: base, ATLASENT_KEY: "k", GITHUB_REPOSITORY: "acme/payments", GITHUB_SHA: "0123456789abcdef0123", ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/oidc?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runner-request-token", ...extra };
    const out = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
      const child = execFile("node", ["deploy-gate/gate.mjs"], { env }, (_e, stdout, stderr) => resolve({ code: child.exitCode, stdout, stderr }));
    });
    server.close();
    return { ...out, seen };
  }

  it("asks GitHub for a token for AtlaSent's audience and sends it with evaluate only", async () => {
    const out = await runWithIdentity({ status: 200, body: { value: OIDC } });
    expect(out.code).toBe(0);
    const asked = out.seen.find((s) => s.url.startsWith("/oidc"))!;
    expect(new URL(asked.url, "http://x").searchParams.get("audience")).toBe("atlasent:actor_identity.v1");
    expect(new URL(asked.url, "http://x").searchParams.get("api-version")).toBe("2.0");
    expect(asked.headers.authorization).toBe("bearer runner-request-token");
    expect(out.seen.find((s) => s.url === "/v1/evaluate")!.headers["atlasent-workload-identity"]).toBe(OIDC);
    expect(out.seen.find((s) => s.url === "/v1/verify-permit")!.headers["atlasent-workload-identity"]).toBeUndefined();
  });

  it("masks the token and never prints it anywhere else", async () => {
    const out = await runWithIdentity({ status: 200, body: { value: OIDC } });
    expect(out.stdout.split("\n").filter((l) => l.includes(OIDC))).toEqual([`::add-mask::${OIDC}`]);
    expect(out.stderr).not.toContain(OIDC);
  });

  it("stops before asking AtlaSent when GitHub won't issue the token", async () => {
    for (const answer of [{ status: 403, body: { message: "no id-token permission" } }, { status: 200, body: {} }, null]) {
      const out = await runWithIdentity(answer);
      expect(out.code).toBe(1);
      expect(out.stderr).toContain("didn't issue this workflow's identity token");
      expect(out.seen.some((s) => s.url === "/v1/evaluate")).toBe(false);
    }
  });

  it("stops when only half of GitHub's token settings are present", async () => {
    const out = await runWithIdentity({ status: 200, body: { value: OIDC } }, { ACTIONS_ID_TOKEN_REQUEST_TOKEN: "" });
    expect(out.code).toBe(1);
    expect(out.seen.some((s) => s.url === "/v1/evaluate")).toBe(false);
  });

  it("sends no token outside a job that may request one, as before", async () => {
    const out = await runWithIdentity(null, { ACTIONS_ID_TOKEN_REQUEST_URL: "", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "" });
    expect(out.code).toBe(0);
    expect(out.seen.some((s) => s.url.startsWith("/oidc"))).toBe(false);
    expect(out.seen.find((s) => s.url === "/v1/evaluate")!.headers["atlasent-workload-identity"]).toBeUndefined();
  });
});
