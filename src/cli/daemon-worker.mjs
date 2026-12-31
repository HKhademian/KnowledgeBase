import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveKbHome } from '../core/constants.mjs';
import { startDaemonServer } from '../daemon/server.mjs';

/**
 * Background kb-daemon entry point. Binds the hardened zero-TCP IPC endpoint, keeps lean indexes
 * and the RAM-only secret vault resident, auto-exits after the idle timeout, and never writes
 * anything to stdout.
 */
export async function runDaemonWorker({ kbHome, tmpRoot, env = process.env, instance, idleTimeout, cwd, log = null }) {
  const emit = typeof log === 'function' ? log : (entry) => process.stderr.write(`${JSON.stringify(entry)}\n`);
  const server = await startDaemonServer({
    kbHome,
    tmpRoot,
    env,
    instance,
    ...(idleTimeout !== undefined ? { idleTimeout } : {}),
    ...(cwd !== undefined ? { cwd } : {}),
  });
  emit({
    event: 'daemon.started',
    pid: process.pid,
    instance: server.paths.instance,
    transport: server.paths.transport,
  });

  let shuttingDown = false;
  const shutdown = async (reason) => {
    if (shuttingDown) return;
    shuttingDown = true;
    emit({ event: 'daemon.stopping', reason });
    try {
      await server.stop();
    } finally {
      emit({ event: 'daemon.stopped', reason });
    }
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));
  server.on('idle-exit', () => emit({ event: 'daemon.idle-exit' }));

  await server.waitForExit();
}

export function parseWorkerArgv(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--home' && argv[i + 1] !== undefined) {
      out.home = argv[i + 1];
      i += 1;
    } else if (token === '--tmp-root' && argv[i + 1] !== undefined) {
      out.tmpRoot = argv[i + 1];
      i += 1;
    } else if (token === '--instance' && argv[i + 1] !== undefined) {
      out.instance = argv[i + 1];
      i += 1;
    } else if (token === '--idle-timeout' && argv[i + 1] !== undefined) {
      out.idleTimeout = argv[i + 1];
      i += 1;
    } else if (token === '--cwd' && argv[i + 1] !== undefined) {
      const value = argv[i + 1];
      if (
        typeof value !== 'string' ||
        value.length === 0 ||
        value.includes('\0') ||
        value.trim().length === 0
      ) {
        throw new Error('Invalid --cwd value');
      }
      out.cwd = value;
      i += 1;
    } else {
      throw new Error(`Unknown daemon worker argument: ${token}`);
    }
  }
  return out;
}

const isMain = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();

if (isMain) {
  const args = parseWorkerArgv(process.argv.slice(2));
  const kbHome = resolveKbHome({ home: args.home, env: process.env });
  runDaemonWorker({
    kbHome,
    tmpRoot: args.tmpRoot,
    instance: args.instance,
    idleTimeout: args.idleTimeout,
    ...(args.cwd !== undefined ? { cwd: args.cwd } : {}),
  }).catch((err) => {
    process.stderr.write(`${JSON.stringify({ event: 'daemon.error', code: err?.code ?? 'KB_DAEMON_ERROR', message: String(err?.message ?? err) })}\n`);
    process.exit(err?.code === 'E_INVALID_INSTANCE' || err?.code === 'E_ALREADY_RUNNING' ? 2 : 1);
  });
}
