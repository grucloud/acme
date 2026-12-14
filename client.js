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
} from "./crypto.js";
import { createTransport, fetchDirectory } from "./http.js";

const { and, assign, eq, get, gt, map, not, pick, pipe, switchCase, tap, tryCatch } = rubico;

export const LETS_ENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

const isTerminalAuthzStatus = isIn(["invalid", "revoked", "expired", "deactivated"]);

const enrichChallenge = (accountKey) =>
  switchCase([
    get("token"),
    assign({
      keyAuthorization: ({ token }) => keyAuthorization({ token, accountKey }),
      dns01: ({ token }) => dns01Value({ token, accountKey }),
    }),
    identity,
  ]);

const enrichAuthorization = (accountKey) =>
  assign({
    challenges: pipe([get("challenges", []), map(enrichChallenge(accountKey))]),
  });

const reject = (error) => Promise.reject(error);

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

const retryDelayMs = (defaultMs) =>
  pipe([
    get("retry-after", ""),
    callProp("trim"),
    switchCase([
      and([not(isEmpty), pipe([Number, Number.isFinite]), pipe([Number, gt(identity, 0)])]),
      (raw) => Number(raw) * 1000,
      () => defaultMs,
    ]),
  ]);

// Builds an RFC 8555 ACME v2 client from a resolved directory (no classes)
const buildClient = ({
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
}) => (directory) => {
  const { signedPost } = createTransport({ directory, fetch });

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
        payload: {
          contact,
          termsOfServiceAgreed,
          ...(onlyReturnExisting ? { onlyReturnExisting: true } : {}),
        },
      },
      [signedPost, ({ headers, body }) => ({ url: headers.location, account: body })],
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
      [signedPost, ({ headers, body }) => ({ url: headers.location, order: body })],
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

  const pollResource = ({ request, isTerminal, onTerminal, attemptsLeft = maxPollAttempts }) =>
    pipe(
      request,
      [
        signedPost,
        switchCase([
          eq(get("body.status"), "valid"),
          get("body"),
          pipe([get("body.status"), isTerminal]),
          pipe([get("body"), onTerminal, reject]),
          eq(attemptsLeft, 1),
          () => reject(new Error("ACME polling timed out waiting for valid status.")),
          pipe([
            get("headers"),
            retryDelayMs(pollIntervalMs),
            delay,
            () => pollResource({ request, isTerminal, onTerminal, attemptsLeft: attemptsLeft - 1 }),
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
    domainKey,
    challengeType = "http-01",
    onChallenge,
    onChallengeCleanup,
  }) =>
    pipe(
      {
        accountKey,
        accountUrl,
        domains,
        domainKey: domainKey ?? generateDomainKey(),
        challengeType,
        onChallenge,
        onChallengeCleanup,
      },
      [
        assign({ createdOrder: createOrder }),
        assign({
          authorizations: ({ accountKey: key, accountUrl: kid, createdOrder }) =>
            pipe(
              createdOrder,
              [
                get("order.authorizations", []),
                map((authzUrl) =>
                  pipe(authzUrl, [
                    fetchAuthz({ accountKey: key, accountUrl: kid }),
                    assign({ _url: () => authzUrl }),
                  ])),
              ],
            ),
        }),
        tap(({ accountKey: key, accountUrl: kid, authorizations, challengeType: type, onChallenge: setup, onChallengeCleanup: cleanup }) =>
          pipe(
            authorizations,
            [
              map.series(
                solveAuthorization({
                  accountKey: key,
                  accountUrl: kid,
                  challengeType: type,
                  onChallenge: setup,
                  onChallengeCleanup: cleanup,
                }),
              ),
            ],
          )),
        assign({ csr: createCsr }),
        assign({
          finalized: ({ accountKey: key, accountUrl: kid, createdOrder, csr }) =>
            finalizeOrder({
              accountKey: key,
              accountUrl: kid,
              finalizeUrl: createdOrder.order.finalize,
              csr: csr.base64url,
            }),
        }),
        assign({
          validOrder: ({ accountKey: key, accountUrl: kid, createdOrder, finalized }) =>
            pipe(finalized, [
              switchCase([
                eq(get("status"), "valid"),
                identity,
                () => pollOrder({ accountKey: key, accountUrl: kid, orderUrl: createdOrder.url }),
              ]),
            ]),
        }),
        assign({
          certificate: ({ accountKey: key, accountUrl: kid, validOrder }) =>
            downloadCertificate({
              accountKey: key,
              accountUrl: kid,
              certificateUrl: validOrder.certificate,
            }),
        }),
        ({ certificate, domainKey: key, validOrder, csr }) => ({
          certificate,
          domainKey: key,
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
} = {}) =>
  pipe(
    directory,
    [
      switchCase([
        Boolean,
        identity,
        () => fetchDirectory({ directoryUrl, fetch }),
      ]),
      buildClient({ fetch, pollIntervalMs, maxPollAttempts }),
    ],
  );
