import { setTimeout as delay } from "node:timers/promises";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import find from "rubico/x/find.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isIn from "rubico/x/isIn.js";
import {
  createCsr,
  dns01Value,
  generateDomainKey,
  keyAuthorization,
  pemToLeafDerBase64Url,
  validateToken,
} from "./crypto.js";
import { createTransport, fetchDirectory, originOf } from "./http.js";

const { and, assign, eq, get, gte, map, pick, pipe, switchCase, tap, tryCatch } = rubico;

export const LETS_ENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

const isTerminalAuthzStatus = isIn(["invalid", "revoked", "expired", "deactivated"]);

const reject = (error) => Promise.reject(error);

const enrichChallenge = (accountKey) =>
  switchCase([
    (challenge) => challenge?.token !== undefined,
    pipe([
      tap(pipe([get("token"), validateToken])),
      assign({
        keyAuthorization: ({ token }) => keyAuthorization({ token, accountKey }),
        dns01: ({ token }) => dns01Value({ token, accountKey }),
      }),
    ]),
    identity,
  ]);

const enrichAuthorization = (accountKey) =>
  assign({
    challenges: pipe([get("challenges", []), map(enrichChallenge(accountKey))]),
  });

const authzFailureOf = (authzUrl) => (body) =>
  pipe(
    body,
    [
      get("challenges", []),
      find(get("error")),
      (errored) =>
        Object.assign(
          new Error(
            errored?.error?.detail ??
              `ACME authorization ${authzUrl} ended with status "${body.status}".`,
          ),
          {
            authorization: body,
            challengeError: errored?.error,
          },
        ),
    ],
  );

const orderFailureOf = (orderUrl) => (body) =>
  Object.assign(
    new Error(
      body?.error?.detail ??
        `ACME order ${orderUrl} ended with status "${body.status}".`,
    ),
    { order: body },
  );

const clampDelay = (maxMs) => (ms) => Math.min(Math.max(0, ms), maxMs);

const retryDelayMs = ({ defaultMs, maxMs }) =>
  pipe([
    get("retry-after", ""),
    callProp("trim"),
    switchCase([
      isEmpty,
      () => defaultMs,
      pipe([Number, and([Number.isFinite, gte(identity, 0)])]),
      (raw) => Number(raw) * 1000,
      pipe([Date.parse, Number.isFinite]),
      (raw) => Date.parse(raw) - Date.now(),
      () => defaultMs,
    ]),
    clampDelay(maxMs),
  ]);

const requireLocation = switchCase([
  get("headers.location"),
  identity,
  () => reject(new Error("ACME server did not return a Location header.")),
]);

// Builds an RFC 8555 ACME v2 client from a resolved directory (no classes)
const buildClient = ({
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
  timeoutMs = 30000,
  maxRetryDelayMs = 60000,
  allowedOrigin,
  allowInsecureHttp = false,
}) => (directory) => {
  const { signedPost } = createTransport({
    directory,
    fetch,
    timeoutMs,
    allowedOrigin,
    allowInsecureHttp,
  });

  const createAccount = ({
    accountKey,
    contact = [],
    termsOfServiceAgreed = true,
    onlyReturnExisting = false,
  }) =>
    pipe(
      {
        url: directory.newAccount,
        accountKey,
        useJwk: true,
        payload: {
          contact,
          termsOfServiceAgreed,
          ...(onlyReturnExisting ? { onlyReturnExisting: true } : {}),
        },
      },
      [
        signedPost,
        requireLocation,
        ({ headers, body }) => ({ url: headers.location, account: body }),
      ],
    );

  const createOrder = ({ accountKey, accountUrl, domains, notBefore, notAfter }) =>
    pipe(
      {
        url: directory.newOrder,
        accountKey,
        accountUrl,
        payload: {
          identifiers: pipe(domains, [map((value) => ({ type: "dns", value }))]),
          ...(notBefore ? { notBefore } : {}),
          ...(notAfter ? { notAfter } : {}),
        },
      },
      [
        signedPost,
        requireLocation,
        ({ headers, body }) => ({ url: headers.location, order: body }),
      ],
    );

  const getOrder = ({ accountKey, accountUrl, orderUrl }) =>
    pipe(
      { url: orderUrl, payload: "", accountKey, accountUrl },
      [signedPost, get("body")],
    );

  const getAuthorization = ({ accountKey, accountUrl, authzUrl }) =>
    pipe(
      { url: authzUrl, payload: "", accountKey, accountUrl },
      [signedPost, get("body"), enrichAuthorization(accountKey)],
    );

  const fetchAuthz = ({ accountKey, accountUrl }) => (authzUrl) =>
    getAuthorization({ accountKey, accountUrl, authzUrl });

  const getAuthorizations = ({ accountKey, accountUrl, order }) =>
    pipe(
      order,
      [
        get("authorizations", []),
        map(fetchAuthz({ accountKey, accountUrl })),
      ],
    );

  const triggerChallenge = ({ accountKey, accountUrl, challengeUrl }) =>
    pipe(
      { url: challengeUrl, payload: {}, accountKey, accountUrl },
      [signedPost, get("body")],
    );

  const pollResource = ({
    request,
    isDone = eq(identity, "valid"),
    isTerminal,
    onTerminal,
    attemptsLeft = maxPollAttempts,
  }) =>
    pipe(
      request,
      [
        signedPost,
        switchCase([
          pipe([get("body.status"), isDone]),
          get("body"),
          pipe([get("body.status"), isTerminal]),
          pipe([get("body"), onTerminal, reject]),
          eq(attemptsLeft, 1),
          () => reject(new Error("ACME polling timed out.")),
          pipe([
            get("headers"),
            retryDelayMs({ defaultMs: pollIntervalMs, maxMs: maxRetryDelayMs }),
            delay,
            () =>
              pollResource({
                request,
                isDone,
                isTerminal,
                onTerminal,
                attemptsLeft: attemptsLeft - 1,
              }),
          ]),
        ]),
      ],
    );

  const pollAuthorization = ({ accountKey, accountUrl, authzUrl }) =>
    pollResource({
      request: { url: authzUrl, payload: "", accountKey, accountUrl },
      isTerminal: isTerminalAuthzStatus,
      onTerminal: authzFailureOf(authzUrl),
    });

  const finalizeOrder = ({ accountKey, accountUrl, finalizeUrl, csr }) =>
    pipe(
      { url: finalizeUrl, payload: { csr }, accountKey, accountUrl },
      [signedPost, get("body")],
    );

  const pollOrderReady = ({ accountKey, accountUrl, orderUrl }) =>
    pollResource({
      request: { url: orderUrl, payload: "", accountKey, accountUrl },
      isDone: isIn(["ready", "valid"]),
      isTerminal: eq(identity, "invalid"),
      onTerminal: orderFailureOf(orderUrl),
    });

  const pollOrder = ({ accountKey, accountUrl, orderUrl }) =>
    pollResource({
      request: { url: orderUrl, payload: "", accountKey, accountUrl },
      isTerminal: eq(identity, "invalid"),
      onTerminal: orderFailureOf(orderUrl),
    });

  const downloadCertificate = ({ accountKey, accountUrl, certificateUrl }) =>
    pipe(
      {
        url: certificateUrl,
        payload: "",
        accountKey,
        accountUrl,
        accept: "application/pem-certificate-chain",
      },
      [signedPost, get("body")],
    );

  const revokeCertificate = ({ accountKey, accountUrl, certificatePem, reason }) =>
    pipe(
      {
        url: directory.revokeCert,
        accountKey,
        accountUrl,
        payload: {
          certificate: pemToLeafDerBase64Url(certificatePem),
          ...(reason !== undefined ? { reason } : {}),
        },
      },
      [signedPost, pick(["status"])],
    );

  const challengeInfoOf = (authz) =>
    pipe([
      assign({
        domain: () => authz.identifier?.value,
        authz: () => authz,
        challenge: identity,
      }),
      pick(["domain", "authz", "challenge", "token", "keyAuthorization", "dns01"]),
    ]);

  const runChallengeWithCleanup = ({ accountKey, accountUrl, authzUrl, onChallenge, onChallengeCleanup }) =>
    (challengeInfo) =>
      pipe(
        challengeInfo,
        [
          tap((info) => onChallenge?.(info)),
          tryCatch(
            pipe([
              (info) => triggerChallenge({ accountKey, accountUrl, challengeUrl: info.challenge.url }),
              () => pollAuthorization({ accountKey, accountUrl, authzUrl }),
              tap(() => onChallengeCleanup?.(challengeInfo)),
            ]),
            (error, info) =>
              pipe(info, [
                tryCatch((item) => Promise.resolve(onChallengeCleanup?.(item)), () => undefined),
                () => reject(error),
              ]),
          ),
        ],
      );

  const solveAuthorization = ({ accountKey, accountUrl, challengeType, onChallenge, onChallengeCleanup }) =>
    switchCase([
      eq(get("status"), "valid"),
      identity,
      (authz) =>
        pipe(
          authz,
          [
            get("challenges", []),
            find(eq(get("type"), challengeType)),
            switchCase([
              Boolean,
              pipe([
                challengeInfoOf(authz),
                runChallengeWithCleanup({
                  accountKey,
                  accountUrl,
                  authzUrl: authz.url ?? authz._url,
                  onChallenge,
                  onChallengeCleanup,
                }),
              ]),
              () =>
                reject(
                  new Error(`No ${challengeType} challenge offered for ${authz.identifier?.value}.`),
                ),
            ]),
          ],
        ),
    ]);

  const obtainCertificate = ({
    accountKey,
    accountUrl,
    domains,
    domainKey = generateDomainKey(),
    challengeType = "http-01",
    onChallenge,
    onChallengeCleanup,
  }) =>
    pipe(
      { domains, domainKey },
      [
        assign({ createdOrder: () => createOrder({ accountKey, accountUrl, domains }) }),
        assign({
          authorizations: pipe([
            get("createdOrder.order.authorizations", []),
            map((authzUrl) =>
              pipe(authzUrl, [
                fetchAuthz({ accountKey, accountUrl }),
                assign({ _url: () => authzUrl }),
              ])),
          ]),
        }),
        tap(pipe([
          get("authorizations"),
          map.series(
            solveAuthorization({
              accountKey,
              accountUrl,
              challengeType,
              onChallenge,
              onChallengeCleanup,
            }),
          ),
        ])),
        assign({
          readyOrder: ({ createdOrder }) =>
            pollOrderReady({ accountKey, accountUrl, orderUrl: createdOrder.url }),
        }),
        assign({ csr: createCsr }),
        assign({
          finalized: switchCase([
            eq(get("readyOrder.status"), "valid"),
            get("readyOrder"),
            ({ createdOrder, csr }) =>
              finalizeOrder({
                accountKey,
                accountUrl,
                finalizeUrl: createdOrder.order.finalize,
                csr: csr.base64url,
              }),
          ]),
        }),
        assign({
          validOrder: ({ createdOrder, finalized }) =>
            pipe(finalized, [
              switchCase([
                eq(get("status"), "valid"),
                identity,
                () => pollOrder({ accountKey, accountUrl, orderUrl: createdOrder.url }),
              ]),
            ]),
        }),
        assign({
          certificate: ({ validOrder }) =>
            downloadCertificate({
              accountKey,
              accountUrl,
              certificateUrl: validOrder.certificate,
            }),
        }),
        ({ certificate, validOrder, csr }) => ({
          certificate,
          domainKey,
          order: validOrder,
          csr,
        }),
      ],
    );

  return {
    directory,
    getDirectory: () => directory,
    createAccount,
    createOrder,
    getOrder,
    getAuthorization,
    getAuthorizations,
    triggerChallenge,
    pollAuthorization,
    finalizeOrder,
    pollOrder,
    downloadCertificate,
    revokeCertificate,
    obtainCertificate,
  };
};

// Fetches the ACME directory upfront (unless supplied) and builds an RFC 8555 client
export const createAcmeClient = ({
  directoryUrl = LETS_ENCRYPT_STAGING,
  directory,
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
  timeoutMs = 30000,
  maxRetryDelayMs = 60000,
  allowInsecureHttp = false,
} = {}) =>
  pipe(
    directory,
    [
      switchCase([
        Boolean,
        identity,
        () => fetchDirectory({ directoryUrl, fetch, timeoutMs, allowInsecureHttp }),
      ]),
      (resolvedDirectory) =>
        buildClient({
          fetch,
          pollIntervalMs,
          maxPollAttempts,
          timeoutMs,
          maxRetryDelayMs,
          allowedOrigin: directory
            ? originOf(resolvedDirectory?.newNonce)
            : originOf(directoryUrl) ?? originOf(resolvedDirectory?.newNonce),
          allowInsecureHttp,
        })(resolvedDirectory),
    ],
  );
