import assert from "node:assert/strict";
import { test } from "node:test";
import { all, callProp, get, identity, pipe, tap, applyTo } from "riocuru";
import { generateAccountKey } from "../crypto.js";
import {
  createTransport,
  fetchDirectory,
  originOf,
  validateUrl,
} from "../http.js";

const assertEqual = (expected) => (actual) => assert.equal(actual, expected);

const makeResponseFetch = (response) => () => Promise.resolve(response);

const makeTextResponse = ({ ok, status, contentType, textBody }) =>
  makeResponseFetch({
    ok,
    status,
    headers: new Headers({ "content-type": contentType }),
    text: () => Promise.resolve(textBody),
  });

const makeStreamResponseFetch = (streamOpts) =>
  makeResponseFetch(
    new Response(new ReadableStream(streamOpts), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  );

const makeCountingFetch = pipe(
  callProp("values"),
  (iterator) => () => pipe(iterator, callProp("next"), get("value"), applyTo())
);

test("originOf handles non-http protocols and malformed URLs", () =>
  pipe(
    tap(() =>
      assert.equal(
        originOf("https://acme.example/directory"),
        "https://acme.example"
      )
    ),
    tap(() => assert.equal(originOf("ftp://acme.example/file"), undefined)),
    tap(() => assert.equal(originOf("not-a-valid-url"), undefined))
  )());

test("validateUrl rejects malformed URLs", () =>
  assert.rejects(() => pipe("not-a-url", validateUrl()), /Invalid ACME URL/));

test(
  "fetchDirectory handles non-ok HTTP status, non-stream text responses, and invalid JSON",
  pipe(
    () =>
      assert.rejects(
        () =>
          fetchDirectory({
            directoryUrl: "https://acme.example/directory",
            fetch: makeTextResponse({
              ok: false,
              status: 500,
              contentType: "text/plain",
              textBody: "Internal Server Error",
            }),
          }),
        /Failed to fetch ACME directory \(500\)/
      ),
    () =>
      assert.rejects(
        () =>
          fetchDirectory({
            directoryUrl: "https://acme.example/directory",
            fetch: makeTextResponse({
              ok: true,
              status: 200,
              contentType: "application/json",
              textBody: "x".repeat(200),
            }),
            maxResponseBytes: 32,
          }),
        /exceeds maximum size/
      ),
    () =>
      assert.rejects(
        () =>
          fetchDirectory({
            directoryUrl: "https://acme.example/directory",
            fetch: makeTextResponse({
              ok: true,
              status: 200,
              contentType: "application/json",
              textBody: "{not-valid-json",
            }),
          }),
        /not a valid JSON object/
      )
  )
);

test(
  "readStreamLimit handles cancel rejection and stream read errors",
  pipe(
    () =>
      assert.rejects(
        () =>
          fetchDirectory({
            directoryUrl: "https://acme.example/directory",
            fetch: makeStreamResponseFetch({
              pull: pipe(
                all({
                  controller: identity,
                  chunk: () => new Uint8Array(128).fill(65),
                }),
                ({ controller, chunk }) => controller.enqueue(chunk)
              ),
              cancel: () => Promise.reject(new Error("cancel failed")),
            }),
            maxResponseBytes: 32,
          }),
        /exceeds maximum size/
      ),
    () =>
      assert.rejects(
        () =>
          fetchDirectory({
            directoryUrl: "https://acme.example/directory",
            fetch: makeStreamResponseFetch({
              pull: () => Promise.reject(new Error("stream read boom")),
            }),
          }),
        /stream read boom/
      )
  )
);

test("createTransport covers getNonce, missing origin, nonce fetch failure, malformed POST nonce, and empty error body", () =>
  pipe(
    all({
      directory: () => ({
        newNonce: "https://acme.example/new-nonce",
        newAccount: "https://acme.example/new-account",
      }),
      accountKey: generateAccountKey,
    }),
    tap(() =>
      assert.rejects(
        () => createTransport({ directory: {} }).getNonce(),
        /missing valid newNonce origin/
      )
    ),
    tap(({ directory }) =>
      assert.rejects(
        () =>
          createTransport({
            directory,
            fetch: () => Promise.resolve(new Response(null, { status: 503 })),
          }).getNonce(),
        /Failed to fetch ACME nonce \(503\)/
      )
    ),
    tap(({ directory, accountKey }) =>
      pipe(
        all({
          directory,
          fetch: pipe(
            () => [
              () =>
                Promise.resolve(
                  new Response(null, {
                    status: 200,
                    headers: { "Replay-Nonce": "good-nonce-1" },
                  })
                ),
              () =>
                Promise.resolve(
                  new Response(JSON.stringify({ status: "valid" }), {
                    status: 201,
                    headers: {
                      "Content-Type": "application/json",
                      "Replay-Nonce": "bad nonce!",
                    },
                  })
                ),
            ],
            makeCountingFetch
          ),
        }),
        createTransport,
        tap(pipe(callProp("getNonce"), assertEqual("good-nonce-1"))),
        all({
          directory,
          fetch: pipe(
            () => [
              () =>
                Promise.resolve(
                  new Response(null, {
                    status: 200,
                    headers: { "Replay-Nonce": "good-nonce-1" },
                  })
                ),
              () =>
                Promise.resolve(
                  new Response(JSON.stringify({ status: "valid" }), {
                    status: 201,
                    headers: {
                      "Content-Type": "application/json",
                      "Replay-Nonce": "bad nonce!",
                    },
                  })
                ),
            ],
            makeCountingFetch
          ),
        }),
        createTransport,
        (tBadPost) =>
          assert.rejects(
            () =>
              tBadPost.signedPost({
                url: directory.newAccount,
                payload: {},
                accountKey,
                useJwk: true,
              }),
            /malformed Replay-Nonce/
          )
      )()
    ),
    tap(({ directory, accountKey }) =>
      pipe(
        all({
          directory,
          fetch: pipe(
            () => [
              () =>
                Promise.resolve(
                  new Response(null, {
                    status: 200,
                    headers: { "Replay-Nonce": "good-nonce-2" },
                  })
                ),
              () =>
                Promise.resolve(
                  new Response("", {
                    status: 500,
                    headers: { "Replay-Nonce": "good-nonce-3" },
                  })
                ),
            ],
            makeCountingFetch
          ),
        }),
        createTransport,
        (tEmptyErr) =>
          assert.rejects(
            () =>
              tEmptyErr.signedPost({
                url: directory.newAccount,
                payload: {},
                accountKey,
                useJwk: true,
              }),
            /ACME request failed with status 500/
          )
      )()
    )
  )());
