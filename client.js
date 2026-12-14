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
import { createTransport } from "./http.js";

const { and, assign, eq, get, gt, map, not, pipe, switchCase, tap, tryCatch } = rubico;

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

const authzFailureOf = ({ authzUrl, body }) =>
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

const orderFailureOf = ({ orderUrl, body }) =>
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

// Creates an RFC 8555 ACME v2 client without classes
export const createAcmeClient = ({
  directoryUrl = LETS_ENCRYPT_STAGING,
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
} = {}) => {
  const { getDirectory, signedPost } = createTransport({ directoryUrl, fetch });

  const createAccount = ({
    accountKey,
    contact = [],
    termsOfServiceAgreed = true,
    onlyReturnExisting = false,
  }) =>
    pipe(
      { accountKey, contact, termsOfServiceAgreed, onlyReturnExisting },
      [
        assign({ url: pipe([getDirectory, get("newAccount")]) }),
        ({ url, accountKey: key, contact: emails, termsOfServiceAgreed: agreed, onlyReturnExisting: existingOnly }) =>
          signedPost({
            url,
            accountKey: key,
            payload: {
              contact: emails,
              termsOfServiceAgreed: agreed,
              ...(existingOnly ? { onlyReturnExisting: true } : {}),
            },
          }),
        ({ headers, body }) => ({ url: headers.location, account: body }),
      ],
    );

  const createOrder = ({ accountKey, accountUrl, domains, notBefore, notAfter }) =>
    pipe(
      { accountKey, accountUrl, domains, notBefore, notAfter },
      [
        assign({ url: pipe([getDirectory, get("newOrder")]) }),
        ({ url, accountKey: key, accountUrl: kid, domains: list, notBefore: start, notAfter: end }) =>
          signedPost({
            url,
            accountKey: key,
            accountUrl: kid,
            payload: {
              identifiers: pipe(list, [map((value) => ({ type: "dns", value }))]),
              ...(start ? { notBefore: start } : {}),
              ...(end ? { notAfter: end } : {}),
            },
          }),
        ({ headers, body }) => ({ url: headers.location, order: body }),
      ],
    );

  const getOrder = ({ accountKey, accountUrl, orderUrl }) =>
    pipe(
      signedPost({ url: orderUrl, payload: "", accountKey, accountUrl }),
      [get("body")],
    );

  const getAuthorization = ({ accountKey, accountUrl, authzUrl }) =>
    pipe(
      signedPost({ url: authzUrl, payload: "", accountKey, accountUrl }),
      [get("body"), enrichAuthorization(accountKey)],
    );

  const getAuthorizations = ({ accountKey, accountUrl, order }) =>
    pipe(
      order,
      [
        get("authorizations", []),
        map((authzUrl) => getAuthorization({ accountKey, accountUrl, authzUrl })),
      ],
    );

  const triggerChallenge = ({ accountKey, accountUrl, challengeUrl }) =>
    pipe(
      signedPost({ url: challengeUrl, payload: {}, accountKey, accountUrl }),
      [get("body")],
    );

  const pollResource = ({ load, isTerminal, onTerminal, attemptsLeft = maxPollAttempts }) =>
    pipe(
      load(),
      [
        switchCase([
          eq(get("body.status"), "valid"),
          get("body"),
          pipe([get("body.status"), isTerminal]),
          pipe([get("body"), onTerminal, (error) => Promise.reject(error)]),
          eq(attemptsLeft, 1),
          () => Promise.reject(new Error("ACME polling timed out waiting for valid status.")),
          pipe([
            get("headers"),
            retryDelayMs(pollIntervalMs),
            delay,
            () => pollResource({ load, isTerminal, onTerminal, attemptsLeft: attemptsLeft - 1 }),
          ]),
        ]),
      ],
    );

  const pollAuthorization = ({ accountKey, accountUrl, authzUrl }) =>
    pollResource({
      load: () => signedPost({ url: authzUrl, payload: "", accountKey, accountUrl }),
      isTerminal: isTerminalAuthzStatus,
      onTerminal: (body) => authzFailureOf({ authzUrl, body }),
    });

  const finalizeOrder = ({ accountKey, accountUrl, finalizeUrl, csr }) =>
    pipe(
      signedPost({ url: finalizeUrl, payload: { csr }, accountKey, accountUrl }),
      [get("body")],
    );

  const pollOrder = ({ accountKey, accountUrl, orderUrl }) =>
    pollResource({
      load: () => signedPost({ url: orderUrl, payload: "", accountKey, accountUrl }),
      isTerminal: eq(identity, "invalid"),
      onTerminal: (body) => orderFailureOf({ orderUrl, body }),
    });

  const downloadCertificate = ({ accountKey, accountUrl, certificateUrl }) =>
    pipe(
      signedPost({
        url: certificateUrl,
        payload: "",
        accountKey,
        accountUrl,
        accept: "application/pem-certificate-chain",
      }),
      [get("body")],
    );

  const revokeCertificate = ({ accountKey, accountUrl, certificatePem, reason }) =>
    pipe(
      { accountKey, accountUrl, certificatePem, reason },
      [
        assign({ url: pipe([getDirectory, get("revokeCert")]) }),
        ({ url, accountKey: key, accountUrl: kid, certificatePem: pem, reason: code }) =>
          signedPost({
            url,
            accountKey: key,
            accountUrl: kid,
            payload: {
              certificate: pemToLeafDerBase64Url(pem),
              ...(code !== undefined ? { reason: code } : {}),
            },
          }),
        ({ status }) => ({ status }),
      ],
    );

  const runChallengeWithCleanup = ({ accountKey, accountUrl, challengeInfo, authzUrl, onChallenge, onChallengeCleanup }) =>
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
              () => Promise.reject(error),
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
              (challenge) =>
                runChallengeWithCleanup({
                  accountKey,
                  accountUrl,
                  authzUrl: authz.url ?? authz._url,
                  onChallenge,
                  onChallengeCleanup,
                  challengeInfo: {
                    domain: authz.identifier?.value,
                    authz,
                    challenge,
                    token: challenge.token,
                    keyAuthorization: challenge.keyAuthorization,
                    dns01: challenge.dns01,
                  },
                }),
              () =>
                Promise.reject(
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
        assign({
          createdOrder: ({ accountKey: key, accountUrl: kid, domains: list }) =>
            createOrder({ accountKey: key, accountUrl: kid, domains: list }),
        }),
        assign({
          authorizations: ({ accountKey: key, accountUrl: kid, createdOrder }) =>
            pipe(
              createdOrder,
              [
                get("order.authorizations", []),
                map((authzUrl) =>
                  pipe(getAuthorization({ accountKey: key, accountUrl: kid, authzUrl }), [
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
        assign({
          csr: ({ domains: list, domainKey: key }) => createCsr({ domains: list, domainKey: key }),
        }),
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
    getDirectory,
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
