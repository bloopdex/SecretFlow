// Runs the SDK against the real server binary (GUARDCHANGE_BIN, default: the workspace debug build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { once } from "node:events";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GuardChangeClient, GuardChangeError, isLoopbackUrl } from "../src/index.ts";

const exe = process.platform === "win32" ? ".exe" : "";
const BIN = process.env.GUARDCHANGE_BIN ?? join(import.meta.dirname, "../../../target/debug/guardchange" + exe);

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
  });

test("value, acknowledge and errors against a real server", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "guardchange-sdk-"));
  const data = join(dir, "data");
  const token = execFileSync(BIN, ["server", "init", "--data-dir", data], { encoding: "utf8" }).trim();
  const port = await freePort();
  const server = spawn(BIN, ["server", "run", "--listen", `127.0.0.1:${port}`, "--data-dir", data], {
    stdio: "ignore",
  });
  t.after(async () => {
    const exited = once(server, "exit");
    server.kill();
    await exited; // Windows keeps the database open until the process is gone
    rmSync(dir, { recursive: true, force: true });
  });
  const c = new GuardChangeClient({ server: `http://127.0.0.1:${port}/`, token });
  for (let i = 0; ; i++) {
    try {
      await c.get("/v1/status");
      break;
    } catch (e) {
      if (i > 100) throw e;
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  await c.post("/v1/secrets", { path: "sdk/db", environment: "test", value: "sdk-test-value-7d1e" });
  const v = await c.value("sdk/db");
  assert.deepEqual(v, { path: "sdk/db", version: 1, value: "sdk-test-value-7d1e" });
  await c.acknowledge("sdk/db", 1);
  const d = (await c.describe("sdk/db")) as { consumers: { identity: string; evidence: string }[] };
  assert.equal(d.consumers[0]?.evidence, "acknowledged");
  assert.ok(!JSON.stringify(d).includes("sdk-test-value"), "describe never carries values");

  await assert.rejects(c.value("sdk/missing"), (e: GuardChangeError) => e.status === 404 && e.code === "not_found");
  const anonymous = new GuardChangeClient({ server: c.server });
  await assert.rejects(anonymous.value("sdk/db"), (e: GuardChangeError) => e.status === 401);
});

test("tokens never go over plain HTTP to a remote host", () => {
  assert.ok(isLoopbackUrl("http://127.0.0.1:8200") && isLoopbackUrl("http://localhost"));
  assert.ok(!isLoopbackUrl("http://127.0.0.1.evil.com") && !isLoopbackUrl("http://10.0.0.1"));
  assert.throws(() => new GuardChangeClient({ server: "http://10.0.0.1:8200", token: "t" }), GuardChangeError);
  assert.throws(() => new GuardChangeClient({ server: "HTTP://10.0.0.1:8200", token: "t" }), GuardChangeError);
  // Spellings fetch still reads as plain HTTP to 10.0.0.1 (review finding before 1.10).
  for (const server of ["http:10.0.0.1:8200", "http:/10.0.0.1:8200", " http://10.0.0.1:8200", "ht\ttp://10.0.0.1:8200", "http:\\\\10.0.0.1:8200", "not a url"]) {
    assert.throws(() => new GuardChangeClient({ server, token: "t" }), GuardChangeError, JSON.stringify(server));
  }
  assert.equal(new GuardChangeClient({ server: "http://127.0.0.1:1///" }).server, "http://127.0.0.1:1");
  // Linear in the slashes: the regex this replaced took seconds on input like this.
  assert.equal(new GuardChangeClient({ server: "http://h" + "/".repeat(100000) + "x" }).server.length, 100009);
  new GuardChangeClient({ server: "https://10.0.0.1:8200", token: "t" });
});
