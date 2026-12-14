import { setTimeout as delay } from "node:timers/promises";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import find from "rubico/x/find.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isIn from "rubico/x/isIn.js";
import isString from "rubico/x/isString.js";
import {
  createCsr,
  dns01Value,
  generateDomainKey,
  isPlainObject,
  keyAuthorization,
  normalizeDomains,
  pemToLeafDerBase64Url,
  validateToken,
} from "./crypto.js";
import { createTransport, fetchDirectory, originOf, validateUrl } from "./http.js";

const { and, assign, eq, get, gte, lte, map, or, pick, pipe, switchCase, tap, tryCatch } = rubico;

export const LETS_ENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

const isTerminalAuthzStatus = isIn(["invalid", "revoked", "expired", "deactivated"]);
const VALID_REVOCATION_REASONS = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10];
const isValidRevocationReason = or([eq(identity, undefined), isIn(VALID_REVOCATION_REASONS)]);
const isPemCertificate = and([
  isString,
  callProp("includes", "-----BEGIN CERTIFICATE-----"),
  callProp("includes", "-----END CERTIFICATE-----"),
]);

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

const resolveLocation = ({ baseUrl, allowedOrigin, allowInsecureHttp }) =>
  pipe([
    switchCase([
      get("headers.location"),
      identity,
      () => reject(new Error("ACME server did not return a Location header.")),
    ]),
    assign({
      resolvedUrl: pipe([
        get("headers.location"),
        tryCatch(
          (loc) => new URL(loc, baseUrl).href,
          (_err, loc) => reject(new Error(`Invalid Location header: ${loc}`)),
        ),
        validateUrl({ allowedOrigin, allowInsecureHttp }),
      ]),
    }),
  ]);

// Builds an RFC 8555 ACME v2 client from a resolved directory (no classes)
const buildClient = ({
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
  timeoutMs = 30000,
  maxRetryDelayMs = 60000,
  maxResponseBytes = 1048576,
  allowedOrigin,
  allowInsecureHttp = false,
}) => (directory) => {
  const effectiveOrigin = allowedOrigin ?? originOf(directory?.newNonce);
  const { signedPost } = createTransport({
    directory,
    fetch,
    timeoutMs,
    maxResponseBytes,
    allowedOrigin: effectiveOrigin,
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
        resolveLocation({
          baseUrl: directory.newAccount,
          allowedOrigin: effectiveOrigin,
          allowInsecureHttp,
        }),
        ({ resolvedUrl, body }) => ({ url: resolvedUrl, account: body }),
      ],
    );

  const createOrder = ({ accountKey, accountUrl, domains, notBefore, notAfter }) =>
    pipe(
      Promise.resolve(domains),
      [
        normalizeDomains,
        (normalized) => ({
          url: directory.newOrder,
          accountKey,
          accountUrl,
          payload: {
            identifiers: pipe(normalized, [map((value) => ({ type: "dns", value }))]),
            ...(notBefore ? { notBefore } : {}),
            ...(notAfter ? { notAfter } : {}),
          },
        }),
        signedPost,
        resolveLocation({
          baseUrl: directory.newOrder,
          allowedOrigin: effectiveOrigin,
          allowInsecureHttp,
        }),
        ({ resolvedUrl, body }) => ({ url: resolvedUrl, order: body }),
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
          lte(attemptsLeft, 1),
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
      [
        signedPost,
        get("body"),
        switchCase([
          isPemCertificate,
          identity,
          () => reject(new Error("ACME server did not return a valid PEM certificate.")),
        ]),
      ],
    );

  const revokeCertificate = ({ accountKey, accountUrl, certificatePem, reason }) =>
    pipe(
      Promise.resolve({ certificatePem, reason }),
      [
        switchCase([
          pipe([get("reason"), isValidRevocationReason]),
          identity,
          ({ reason: bad }) => reject(new Error(`Invalid RFC 5280 revocation reason: ${bad}`)),
        ]),
        assign({
          certificate: pipe([get("certificatePem"), pemToLeafDerBase64Url]),
        }),
        ({ certificate }) => ({
          url: directory.revokeCert,
          accountKey,
          accountUrl,
          useJwk: !accountUrl,
          payload: {
            certificate,
            ...(reason !== undefined ? { reason } : {}),
          },
        }),
        signedPost,
        pick(["status"]),
      ],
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
          tryCatch(
            pipe([
              tap((info) => onChallenge?.(info)),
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
      pipe([get("status"), isTerminalAuthzStatus]),
      (authz) => reject(authzFailureOf(authz.url ?? authz._url)(authz)),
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
      Promise.resolve(domains),
      [
        normalizeDomains,
        (normalizedDomains) => ({ domains: normalizedDomains, domainKey }),
        assign({
          createdOrder: ({ domains: normalized }) =>
            createOrder({ accountKey, accountUrl, domains: normalized }),
        }),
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
            ({ createdOrder, readyOrder, csr }) =>
              finalizeOrder({
                accountKey,
                accountUrl,
                finalizeUrl: readyOrder.finalize ?? createdOrder.order.finalize,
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
        switchCase([
          get("validOrder.certificate"),
          identity,
          () => reject(new Error("ACME order is valid but missing certificate URL.")),
        ]),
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
  maxResponseBytes = 1048576,
  allowInsecureHttp = false,
} = {}) =>
  pipe(
    Promise.resolve(directory),
    [
      switchCase([
        Boolean,
        identity,
        () => fetchDirectory({ directoryUrl, fetch, timeoutMs, maxResponseBytes, allowInsecureHttp }),
      ]),
      switchCase([
        and([isPlainObject, pipe([get("newNonce"), originOf, Boolean])]),
        identity,
        () => reject(new Error("Invalid ACME directory: missing valid newNonce URL.")),
      ]),
      tap((resolvedDirectory) =>
        pipe(resolvedDirectory.newNonce, [
          validateUrl({
            allowedOrigin: directory
              ? originOf(resolvedDirectory.newNonce)
              : originOf(directoryUrl) ?? originOf(resolvedDirectory.newNonce),
            allowInsecureHttp,
          }),
        ])),
      (resolvedDirectory) =>
        buildClient({
          fetch,
          pollIntervalMs,
          maxPollAttempts,
          timeoutMs,
          maxRetryDelayMs,
          maxResponseBytes,
          allowedOrigin: directory
            ? originOf(resolvedDirectory.newNonce)
            : originOf(directoryUrl) ?? originOf(resolvedDirectory.newNonce),
          allowInsecureHttp,
        })(resolvedDirectory),
    ],
  );
