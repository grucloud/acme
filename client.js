import { setTimeout as delay } from "node:timers/promises";
import {
  all,
  and,
  assign,
  callProp,
  eq,
  find,
  get,
  gte,
  identity,
  isEmpty,
  isIn,
  isString,
  lte,
  map,
  not,
  objOf,
  or,
  pick,
  pipe,
  set,
  switchCase,
  tap,
  tryCatch,
  unless,
  when,
} from "riocuru";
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
import {
  createTransport,
  fetchDirectory,
  originOf,
  validateUrl,
} from "./http.js";

const { parse: parseDate } = Date;

export const LETS_ENCRYPT_PRODUCTION =
  "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING =
  "https://acme-staging-v02.api.letsencrypt.org/directory";

const isTerminalAuthzStatus = isIn([
  "invalid",
  "revoked",
  "expired",
  "deactivated",
]);
const VALID_REVOCATION_REASONS = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10];
const isValidRevocationReason = or(
  eq(identity, undefined),
  isIn(VALID_REVOCATION_REASONS)
);
const isPemCertificate = and(
  isString,
  callProp("includes", "-----BEGIN CERTIFICATE-----"),
  callProp("includes", "-----END CERTIFICATE-----")
);

const reject = (error) => Promise.reject(error);

const enrichChallenge = (accountKey) =>
  switchCase(
    not(eq(get("token"), undefined)),
    pipe(
      tap(pipe(get("token"), validateToken)),
      assign({
        keyAuthorization: pipe(
          all({ token: get("token"), accountKey }),
          keyAuthorization
        ),
        dns01: pipe(all({ token: get("token"), accountKey }), dns01Value),
      })
    ),
    identity
  );

const enrichAuthorization = (accountKey) =>
  assign({
    challenges: pipe(get("challenges", []), map(enrichChallenge(accountKey))),
  });

const authzFailureOf = (authzUrl) => (body) =>
  pipe(body, get("challenges", []), find(get("error")), (errored) =>
    Object.assign(
      new Error(
        errored?.error?.detail ??
          `ACME authorization ${authzUrl} ended with status "${body.status}".`
      ),
      {
        authorization: body,
        challengeError: errored?.error,
      }
    )
  );

const orderFailureOf = (orderUrl) => (body) =>
  Object.assign(
    new Error(
      body?.error?.detail ??
        `ACME order ${orderUrl} ended with status "${body.status}".`
    ),
    { order: body }
  );

const clampDelay = (maxMs) => (ms) => Math.min(Math.max(0, ms), maxMs);

const retryDelayMs = ({ defaultMs, maxMs }) =>
  pipe(
    get("retry-after", ""),
    callProp("trim"),
    switchCase(
      isEmpty,
      () => defaultMs,
      pipe(Number, and(Number.isFinite, gte(identity, 0))),
      (raw) => Number(raw) * 1000,
      pipe(parseDate, Number.isFinite),
      (raw) => Date.parse(raw) - Date.now(),
      () => defaultMs
    ),
    clampDelay(maxMs)
  );

const resolveLocation = ({ baseUrl, allowedOrigin, allowInsecureHttp }) =>
  pipe(
    unless(get("headers.location"), () =>
      reject(new Error("ACME server did not return a Location header."))
    ),
    assign({
      resolvedUrl: pipe(
        get("headers.location"),
        tryCatch(
          (loc) => new URL(loc, baseUrl).href,
          (_err, loc) => reject(new Error(`Invalid Location header: ${loc}`))
        ),
        validateUrl({ allowedOrigin, allowInsecureHttp })
      ),
    })
  );

const pollResourceWith =
  ({ signedPost, pollIntervalMs, maxRetryDelayMs }) =>
  ({
    request,
    isDone = eq(identity, "valid"),
    isTerminal,
    onTerminal,
    attemptsLeft,
  }) =>
    pipe(
      request,
      signedPost,
      switchCase(
        pipe(get("body.status"), isDone),
        get("body"),
        pipe(get("body.status"), isTerminal),
        pipe(get("body"), onTerminal, reject),
        lte(attemptsLeft, 1),
        () => reject(new Error("ACME polling timed out.")),
        pipe(
          get("headers"),
          retryDelayMs({ defaultMs: pollIntervalMs, maxMs: maxRetryDelayMs }),
          delay,
          () =>
            pollResourceWith({ signedPost, pollIntervalMs, maxRetryDelayMs })({
              request,
              isDone,
              isTerminal,
              onTerminal,
              attemptsLeft: attemptsLeft - 1,
            })
        )
      )
    );

const challengeInfoOf = (authz) =>
  pipe(
    assign({
      domain: () => authz.identifier?.value,
      authz: () => authz,
      challenge: identity,
    }),
    pick(["domain", "authz", "challenge", "token", "keyAuthorization", "dns01"])
  );

// Builds an RFC 8555 ACME v2 client from a resolved directory (no classes)
const buildClient =
  ({
    fetch = globalThis.fetch,
    pollIntervalMs = 1000,
    maxPollAttempts = 30,
    timeoutMs = 30000,
    maxRetryDelayMs = 60000,
    maxResponseBytes = 1048576,
    allowedOrigin,
    allowInsecureHttp = false,
  }) =>
  (directory) =>
    pipe(
      directory,
      pipe(
        all({
          directory: identity,
          fetch: () => fetch,
          timeoutMs,
          maxResponseBytes,
          allowedOrigin,
          allowInsecureHttp,
        }),
        createTransport
      ),
      assign({
        createAccount:
          ({ signedPost }) =>
          ({
            accountKey,
            contact = [],
            termsOfServiceAgreed = true,
            onlyReturnExisting = false,
          }) =>
            pipe(
              { contact, termsOfServiceAgreed },
              when(
                () => Boolean(onlyReturnExisting),
                set("onlyReturnExisting", true)
              ),
              (payload) => ({
                url: directory.newAccount,
                accountKey,
                useJwk: true,
                payload,
              }),
              signedPost,
              resolveLocation({
                baseUrl: directory.newAccount,
                allowedOrigin,
                allowInsecureHttp,
              }),
              all({ url: get("resolvedUrl"), account: get("body") })
            ),
        createOrder:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, domains, notBefore, notAfter }) =>
            pipe(
              Promise.resolve(domains),
              normalizeDomains,
              map((value) => ({ type: "dns", value })),
              objOf("identifiers"),
              when(
                () => Boolean(notBefore),
                assign({ notBefore: () => notBefore })
              ),
              when(
                () => Boolean(notAfter),
                assign({ notAfter: () => notAfter })
              ),
              (payload) => ({
                url: directory.newOrder,
                accountKey,
                accountUrl,
                payload,
              }),
              signedPost,
              resolveLocation({
                baseUrl: directory.newOrder,
                allowedOrigin,
                allowInsecureHttp,
              }),
              all({ url: get("resolvedUrl"), order: get("body") })
            ),
        getOrder:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, orderUrl }) =>
            pipe(
              { url: orderUrl, payload: "", accountKey, accountUrl },
              signedPost,
              get("body")
            ),
        getAuthorization:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, authzUrl }) =>
            pipe(
              { url: authzUrl, payload: "", accountKey, accountUrl },
              signedPost,
              get("body"),
              enrichAuthorization(accountKey)
            ),
        triggerChallenge:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, challengeUrl }) =>
            pipe(
              { url: challengeUrl, payload: {}, accountKey, accountUrl },
              signedPost,
              get("body")
            ),
        pollResource: pipe(
          ({ signedPost }) => ({ signedPost, pollIntervalMs, maxRetryDelayMs }),
          pollResourceWith
        ),
        finalizeOrder:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, finalizeUrl, csr }) =>
            pipe(
              { url: finalizeUrl, payload: { csr }, accountKey, accountUrl },
              signedPost,
              get("body")
            ),
        downloadCertificate:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, certificateUrl }) =>
            pipe(
              {
                url: certificateUrl,
                payload: "",
                accountKey,
                accountUrl,
                accept: "application/pem-certificate-chain",
              },
              signedPost,
              get("body"),
              unless(isPemCertificate, () =>
                reject(
                  new Error(
                    "ACME server did not return a valid PEM certificate."
                  )
                )
              )
            ),
        revokeCertificate:
          ({ signedPost }) =>
          ({ accountKey, accountUrl, certificatePem, reason }) =>
            pipe(
              Promise.resolve({ certificatePem, reason }),
              unless(
                pipe(get("reason"), isValidRevocationReason),
                ({ reason: bad }) =>
                  reject(
                    new Error(`Invalid RFC 5280 revocation reason: ${bad}`)
                  )
              ),
              assign({
                certificate: pipe(get("certificatePem"), pemToLeafDerBase64Url),
              }),
              assign({
                payload: pipe(
                  pick(["certificate"]),
                  when(
                    () => pipe(reason, not(eq(identity, undefined))),
                    assign({ reason: () => reason })
                  )
                ),
              }),
              ({ payload }) => ({
                url: directory.revokeCert,
                accountKey,
                accountUrl,
                useJwk: !accountUrl,
                payload,
              }),
              signedPost,
              pick(["status"])
            ),
      }),
      assign({
        fetchAuthz:
          ({ getAuthorization }) =>
          ({ accountKey, accountUrl }) =>
          (authzUrl) =>
            getAuthorization({ accountKey, accountUrl, authzUrl }),
        pollAuthorization:
          ({ pollResource }) =>
          ({ accountKey, accountUrl, authzUrl }) =>
            pollResource({
              request: { url: authzUrl, payload: "", accountKey, accountUrl },
              isTerminal: isTerminalAuthzStatus,
              onTerminal: authzFailureOf(authzUrl),
              attemptsLeft: maxPollAttempts,
            }),
        pollOrderReady:
          ({ pollResource }) =>
          ({ accountKey, accountUrl, orderUrl }) =>
            pollResource({
              request: { url: orderUrl, payload: "", accountKey, accountUrl },
              isDone: isIn(["ready", "valid"]),
              isTerminal: eq(identity, "invalid"),
              onTerminal: orderFailureOf(orderUrl),
              attemptsLeft: maxPollAttempts,
            }),
        pollOrder:
          ({ pollResource }) =>
          ({ accountKey, accountUrl, orderUrl }) =>
            pollResource({
              request: { url: orderUrl, payload: "", accountKey, accountUrl },
              isTerminal: eq(identity, "invalid"),
              onTerminal: orderFailureOf(orderUrl),
              attemptsLeft: maxPollAttempts,
            }),
      }),
      assign({
        getAuthorizations:
          ({ fetchAuthz }) =>
          ({ accountKey, accountUrl, order }) =>
            pipe(
              order,
              get("authorizations", []),
              map(fetchAuthz({ accountKey, accountUrl }))
            ),
        runChallengeWithCleanup:
          ({ triggerChallenge, pollAuthorization }) =>
          ({
            accountKey,
            accountUrl,
            authzUrl,
            onChallenge,
            onChallengeCleanup,
          }) =>
          (challengeInfo) =>
            pipe(
              challengeInfo,
              tryCatch(
                pipe(
                  tap((info) => onChallenge?.(info)),
                  pipe(
                    all({
                      accountKey,
                      accountUrl,
                      challengeUrl: get("challenge.url"),
                    }),
                    triggerChallenge
                  ),
                  pipe(
                    () => ({ accountKey, accountUrl, authzUrl }),
                    pollAuthorization
                  ),
                  tap(() => onChallengeCleanup?.(challengeInfo))
                ),
                (error, info) =>
                  pipe(
                    info,
                    tryCatch(
                      (item) => Promise.resolve(onChallengeCleanup?.(item)),
                      () => undefined
                    ),
                    () => reject(error)
                  )
              )
            ),
      }),
      assign({
        solveAuthorization:
          ({ runChallengeWithCleanup }) =>
          ({
            accountKey,
            accountUrl,
            challengeType,
            onChallenge,
            onChallengeCleanup,
          }) =>
            switchCase(
              eq(get("status"), "valid"),
              identity,
              pipe(get("status"), isTerminalAuthzStatus),
              (authz) =>
                pipe(authz, authzFailureOf(authz.url ?? authz._url), reject),
              (authz) =>
                pipe(
                  authz,
                  get("challenges", []),
                  find(eq(get("type"), challengeType)),
                  switchCase(
                    Boolean,
                    pipe(
                      challengeInfoOf(authz),
                      runChallengeWithCleanup({
                        accountKey,
                        accountUrl,
                        authzUrl: authz.url ?? authz._url,
                        onChallenge,
                        onChallengeCleanup,
                      })
                    ),
                    () =>
                      reject(
                        new Error(
                          `No ${challengeType} challenge offered for ${authz.identifier?.value}.`
                        )
                      )
                  )
                )
            ),
      }),
      assign({
        obtainCertificate:
          ({
            createOrder,
            fetchAuthz,
            solveAuthorization,
            pollOrderReady,
            finalizeOrder,
            pollOrder,
            downloadCertificate,
          }) =>
          ({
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
              normalizeDomains,
              all({ domains: identity, domainKey: () => domainKey }),
              assign({
                createdOrder: pipe(
                  all({
                    accountKey,
                    accountUrl,
                    domains: get("domains"),
                  }),
                  createOrder
                ),
              }),
              assign({
                authorizations: pipe(
                  get("createdOrder.order.authorizations", []),
                  map((authzUrl) =>
                    pipe(
                      authzUrl,
                      fetchAuthz({ accountKey, accountUrl }),
                      assign({ _url: () => authzUrl })
                    )
                  )
                ),
              }),
              tap(
                pipe(
                  get("authorizations"),
                  map.series(
                    solveAuthorization({
                      accountKey,
                      accountUrl,
                      challengeType,
                      onChallenge,
                      onChallengeCleanup,
                    })
                  )
                )
              ),
              assign({
                readyOrder: pipe(
                  all({
                    accountKey,
                    accountUrl,
                    orderUrl: get("createdOrder.url"),
                  }),
                  pollOrderReady
                ),
              }),
              assign({ csr: createCsr }),
              assign({
                finalized: switchCase(
                  eq(get("readyOrder.status"), "valid"),
                  get("readyOrder"),
                  pipe(
                    ({ createdOrder, readyOrder, csr }) => ({
                      accountKey,
                      accountUrl,
                      finalizeUrl:
                        readyOrder.finalize ?? createdOrder.order.finalize,
                      csr: csr.base64url,
                    }),
                    finalizeOrder
                  )
                ),
              }),
              assign({
                validOrder: ({ createdOrder, finalized }) =>
                  pipe(
                    finalized,
                    unless(
                      eq(get("status"), "valid"),
                      pipe(
                        () => ({
                          accountKey,
                          accountUrl,
                          orderUrl: createdOrder.url,
                        }),
                        pollOrder
                      )
                    )
                  ),
              }),
              unless(get("validOrder.certificate"), () =>
                reject(
                  new Error("ACME order is valid but missing certificate URL.")
                )
              ),
              assign({
                certificate: pipe(
                  all({
                    accountKey,
                    accountUrl,
                    certificateUrl: get("validOrder.certificate"),
                  }),
                  downloadCertificate
                ),
              }),
              all({
                certificate: get("certificate"),
                domainKey: get("domainKey"),
                order: get("validOrder"),
                csr: get("csr"),
              })
            ),
      }),
      all({
        directory: () => directory,
        getDirectory: () => () => directory,
        createAccount: get("createAccount"),
        createOrder: get("createOrder"),
        getOrder: get("getOrder"),
        getAuthorization: get("getAuthorization"),
        getAuthorizations: get("getAuthorizations"),
        triggerChallenge: get("triggerChallenge"),
        pollAuthorization: get("pollAuthorization"),
        finalizeOrder: get("finalizeOrder"),
        pollOrder: get("pollOrder"),
        downloadCertificate: get("downloadCertificate"),
        revokeCertificate: get("revokeCertificate"),
        obtainCertificate: get("obtainCertificate"),
      })
    );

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
    unless(
      Boolean,
      pipe(
        () => ({
          directoryUrl,
          fetch,
          timeoutMs,
          maxResponseBytes,
          allowInsecureHttp,
        }),
        fetchDirectory
      )
    ),
    unless(and(isPlainObject, pipe(get("newNonce"), originOf, Boolean)), () =>
      reject(new Error("Invalid ACME directory: missing valid newNonce URL."))
    ),
    all({
      resolvedDirectory: identity,
      allowedOrigin: switchCase(
        () => Boolean(directory),
        pipe(get("newNonce"), originOf),
        () => originOf(directoryUrl)
      ),
    }),
    tap(({ resolvedDirectory, allowedOrigin }) =>
      pipe(
        resolvedDirectory,
        get("newNonce"),
        validateUrl({ allowedOrigin, allowInsecureHttp })
      )
    ),
    ({ resolvedDirectory, allowedOrigin }) =>
      buildClient({
        fetch,
        pollIntervalMs,
        maxPollAttempts,
        timeoutMs,
        maxRetryDelayMs,
        maxResponseBytes,
        allowedOrigin,
        allowInsecureHttp,
      })(resolvedDirectory)
  );
