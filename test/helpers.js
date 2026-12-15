import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import rubico from "rubico";

const { pipe, tap } = rubico;

export const joinIn = (name) => (dir) => join(dir, name);

export const makeTempDir = (context) => (prefix) =>
  pipe([
    tmpdir,
    joinIn(prefix),
    mkdtemp,
    tap((dir) => context.after(() => rm(dir, { recursive: true, force: true }))),
  ])();

export const closeHttpServer = (server) => () =>
  new Promise((resolveClose) => {
    server.closeAllConnections?.();
    server.close(resolveClose);
  });
