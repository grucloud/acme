import assert from "node:assert/strict";
import { test } from "node:test";
import { generateAccountKey } from "../crypto.js";
import { createTransport, fetchDirectory, originOf, validateUrl } from "../http.js";

test("originOf handles non-http protocols and malformed URLs", () => {
  assert.equal(originOf("https://acme.example/directory"), "https://acme.example");
  assert.equal(originOf("ftp://acme.example/file"), undefined);
  assert.equal(originOf("not-a-valid-url"), undefined);
});

test("validateUrl rejects malformed URLs", async () => {
  await assert.rejects(() => validateUrl()("not-a-url"), /Invalid ACME URL/);
});

test("fetchDirectory handles non-ok HTTP status, non-stream text responses, and invalid JSON", async () => {
  const status500Fetch = async () => ({
    ok: false,
    status: 500,
    headers: new Headers({ "content-type": "text/plain" }),
    text: async () => "Internal Server Error",
  });
  await assert.rejects(
    () => fetchDirectory({ directoryUrl: "https://acme.example/directory", fetch: status500Fetch }),
    /Failed to fetch ACME directory \(500\)/,
  );

  const oversizedTextFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => "x".repeat(200),
  });
  await assert.rejects(
    () =>
      fetchDirectory({
        directoryUrl: "https://acme.example/directory",
        fetch: oversizedTextFetch,
        maxResponseBytes: 32,
      }),
    /exceeds maximum size/,
  );

  const invalidJsonFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => "{not-valid-json",
  });
  await assert.rejects(
    () => fetchDirectory({ directoryUrl: "https://acme.example/directory", fetch: invalidJsonFetch }),
    /not a valid JSON object/,
  );
});

test("readStreamLimit handles cancel rejection and stream read errors", async () => {
  const cancelFailingFetch = async () =>
    new Response(
      new ReadableStream({
        pull(controller) {
          controller.enqueue(new Uint8Array(128).fill(65));
        },
        cancel() {
          return Promise.reject(new Error("cancel failed"));
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  await assert.rejects(
    () =>
      fetchDirectory({
        directoryUrl: "https://acme.example/directory",
        fetch: cancelFailingFetch,
        maxResponseBytes: 32,
      }),
    /exceeds maximum size/,
  );

  const erroringStreamFetch = async () =>
    new Response(
      new ReadableStream({
        pull() {
          return Promise.reject(new Error("stream read boom"));
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  await assert.rejects(
    () => fetchDirectory({ directoryUrl: "https://acme.example/directory", fetch: erroringStreamFetch }),
    /stream read boom/,
  );
});

test("createTransport covers getNonce, missing origin, nonce fetch failure, malformed POST nonce, and empty error body", async () => {
  const badTransport = createTransport({ directory: {} });
  await assert.rejects(() => badTransport.getNonce(), /missing valid newNonce origin/);

  const directory = {
    newNonce: "https://acme.example/new-nonce",
    newAccount: "https://acme.example/new-account",
  };
  const accountKey = generateAccountKey();

  const failingNonceFetch = async () => new Response(null, { status: 503 });
  const tFail = createTransport({ directory, fetch: failingNonceFetch });
  await assert.rejects(() => tFail.getNonce(), /Failed to fetch ACME nonce \(503\)/);

  let callNum = 0;
  const okNonceThenBadPostNonceFetch = async () => {
    callNum += 1;
    if (callNum === 1) {
      return new Response(null, { status: 200, headers: { "Replay-Nonce": "good-nonce-1" } });
    }
    return new Response(JSON.stringify({ status: "valid" }), {
      status: 201,
      headers: { "Content-Type": "application/json", "Replay-Nonce": "bad nonce!" },
    });
  };
  const tBadPost = createTransport({ directory, fetch: okNonceThenBadPostNonceFetch });
  assert.equal(await tBadPost.getNonce(), "good-nonce-1");

  callNum = 0;
  await assert.rejects(
    () =>
      tBadPost.signedPost({
        url: directory.newAccount,
        payload: {},
        accountKey,
        useJwk: true,
      }),
    /malformed Replay-Nonce/,
  );

  // Empty 500 error body exercises normalizeErrorBody default branch
  let errCall = 0;
  const emptyErrorFetch = async () => {
    errCall += 1;
    if (errCall === 1) {
      return new Response(null, { status: 200, headers: { "Replay-Nonce": "good-nonce-2" } });
    }
    return new Response("", { status: 500, headers: { "Replay-Nonce": "good-nonce-3" } });
  };
  const tEmptyErr = createTransport({ directory, fetch: emptyErrorFetch });
  await assert.rejects(
    () =>
      tEmptyErr.signedPost({
        url: directory.newAccount,
        payload: {},
        accountKey,
        useJwk: true,
      }),
    /ACME request failed with status 500/,
  );
});
