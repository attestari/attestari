import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

import { AttestariClient } from "../dist/index.js";

const client = new AttestariClient("http://server.test");
let sent = [];

beforeEach(() => {
  sent = [];
  globalThis.fetch = async (url) => {
    sent.push(String(url));
    return new Response("{}", { status: 200 });
  };
});

test("an options object is refused before anything is sent", async () => {
  for (const wrong of [{ dryRun: true }, { expectedManifest: "abc" }, {}, true, null]) {
    await assert.rejects(client.forget("u", wrong), TypeError);
  }
  assert.deepEqual(sent, []);
});

test("correct calls send what they did before", async () => {
  await client.forget("u");
  await client.forget("u", undefined, true);
  await client.forget("u", "dpo", true);
  await client.forget("u", "dpo", false, "abc");
  const base = "http://server.test/v1/forget/u?requested_by=";
  assert.deepEqual(sent, [
    `${base}ts-sdk`,
    `${base}ts-sdk&dry_run=true`,
    `${base}dpo&dry_run=true`,
    `${base}dpo&expected_manifest=abc`,
  ]);
});
