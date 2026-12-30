import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import {
  CaTrustError,
  buildGitCaEnv,
  resolveCaBundle,
  verifyCaBundleFile,
} from '../../src/bootstrap/ca-trust.mjs';
import { checkDoc06CaTrust } from '../../src/doctor/checks.mjs';
import {
  KeychainError,
  createKeychainManager,
  decryptScryptVault,
  detectVaultBackend,
  encryptScryptVault,
  readScryptVaultFile,
  writeScryptVaultFile,
} from '../../src/bootstrap/keychain.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// Pure-Node RFC 8410 Ed25519 self-signed X.509 v3 certificate builder (zero external tools, zero static keys)
function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(parts) {
  return derTag(0x30, Buffer.concat(parts));
}

function derSet(parts) {
  return derTag(0x31, Buffer.concat(parts));
}

function derUtcTime(date) {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function generateSelfSignedCertPem({
  commonName = 'KB Test Root CA',
  notBefore = new Date(Date.now() - 60_000),
  notAfter = new Date(Date.now() + 86_400_000),
} = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });

  const ed25519AlgId = derSeq([Buffer.from([0x06, 0x03, 0x2b, 0x65, 0x70])]);
  const cnOid = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]);
  const cnVal = derTag(0x0c, Buffer.from(commonName, 'utf8'));
  const name = derSeq([derSet([derSeq([cnOid, cnVal])])]);
  const version = derTag(0xa0, derTag(0x02, Buffer.from([0x02])));
  const serial = derTag(0x02, Buffer.from([0x01, 0x42]));
  const validity = derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]);

  const tbsCert = derSeq([version, serial, ed25519AlgId, name, validity, name, spkiDer]);
  const sig = crypto.sign(null, tbsCert, privateKey);
  const sigBitString = derTag(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
  const certDer = derSeq([tbsCert, ed25519AlgId, sigBitString]);

  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

describe('PA-028: 4-OS Keychain backend detection & secret-free argv', () => {
  it('detects all 4 OS backends cleanly including WSL2 OIDC and Linux scrypt fallback', () => {
    const win = detectVaultBackend({ platform: 'win32', env: {} });
    assert.equal(win.os, 'win32');
    assert.equal(win.backend, 'win32-credman');

    const mac = detectVaultBackend({ platform: 'darwin', env: {} });
    assert.equal(mac.os, 'darwin');
    assert.equal(mac.backend, 'darwin-keychain');

    const linuxSs = detectVaultBackend({
      platform: 'linux',
      env: { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' },
      isWsl2: false,
    });
    assert.equal(linuxSs.os, 'linux');
    assert.equal(linuxSs.backend, 'linux-secret-service');
    assert.equal(linuxSs.requiresDaemonUnlock, false);

    const linuxScrypt = detectVaultBackend({
      platform: 'linux',
      env: {},
      isWsl2: false,
    });
    assert.equal(linuxScrypt.os, 'linux');
    assert.equal(linuxScrypt.backend, 'linux-scrypt-vault');
    assert.equal(linuxScrypt.requiresDaemonUnlock, true);

    const wslInterop = detectVaultBackend({
      platform: 'linux',
      env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1_interop' },
    });
    assert.equal(wslInterop.os, 'wsl2');
    assert.equal(wslInterop.backend, 'wsl2-interop');
    assert.equal(wslInterop.oidcDeviceCodeFallback, false);

    const wslOidc = detectVaultBackend({
      platform: 'linux',
      env: { WSL_DISTRO_NAME: 'Ubuntu' },
      hasWslInterop: false,
    });
    assert.equal(wslOidc.os, 'wsl2');
    assert.equal(wslOidc.backend, 'wsl2-oidc-device-code');
    assert.equal(wslOidc.oidcDeviceCodeFallback, true);
  });

  it('invokes OS keychain commands via execFile (shell: false, windowsHide: true) with ZERO secrets in argv', async () => {
    const secretVal = 'kb-ephemeral-cred-987654321';

    for (const cfg of [
      { platform: 'darwin', env: {} },
      { platform: 'linux', env: { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/tmp/bus' }, isWsl2: false },
      { platform: 'win32', env: {} },
      { platform: 'linux', env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1' } },
    ]) {
      const calls = [];
      const mockExecFile = (bin, args, opts, cb) => {
        const stdinStream = new PassThrough();
        let stdinData = '';
        stdinStream.on('data', (chunk) => {
          stdinData += chunk.toString('utf8');
        });
        stdinStream.on('end', () => {
          calls.push({ bin, args, opts, stdinData });
          cb(null, '', '');
        });
        const child = new EventEmitter();
        child.stdin = stdinStream;
        // If caller does not write to stdin, invoke callback on next tick
        queueMicrotask(() => {
          if (!stdinStream.writableEnded) {
            calls.push({ bin, args, opts, stdinData: '' });
            cb(null, `${secretVal}\n`, '');
          }
        });
        return child;
      };

      const mgr = createKeychainManager({ ...cfg, execFile: mockExecFile });
      await mgr.setSecret('remote-git-primary', secretVal);

      assert.equal(calls.length, 1);
      assert.equal(calls[0].opts.shell, false);
      assert.equal(calls[0].opts.windowsHide, true);
      assert.equal(
        calls[0].args.some((a) => String(a).includes(secretVal)),
        false,
        `secret must never appear in argv for ${mgr.backend.backend}`
      );
    }
  });
});

describe('PA-028: Linux scrypt AES-256-GCM vault & RAM-only daemon IPC', () => {
  it('encrypts/decrypts with random salt/IV, stores KDF params, rejects wrong passphrase and tampering', () => {
    const payload = {
      'origin-a': 'kb-secret-alpha-001',
      'origin-b': 'kb-secret-beta-002',
    };
    const passphrase = 'correct-horse-battery-staple';

    const v1 = encryptScryptVault(payload, passphrase, { N: 16384 });
    const v2 = encryptScryptVault(payload, passphrase, { N: 16384 });

    assert.equal(v1.kdf, 'scrypt');
    assert.equal(v1.cipher, 'aes-256-gcm');
    assert.equal(v1.params.N, 16384);
    assert.equal(v1.params.r, 8);
    assert.equal(v1.params.p, 1);
    assert.equal(Object.prototype.hasOwnProperty.call(v1, 'wrapKey'), false);
    assert.notEqual(v1.salt, v2.salt, 'each encryption must generate a fresh random salt');
    assert.notEqual(v1.iv, v2.iv, 'each encryption must generate a fresh random IV');
    assert.notEqual(v1.ciphertext, v2.ciphertext);

    const decrypted = decryptScryptVault(v1, passphrase);
    assert.deepEqual(decrypted, payload);

    // Wrong passphrase fails closed
    assert.throws(
      () => decryptScryptVault(v1, 'wrong-passphrase'),
      (err) => err instanceof KeychainError && err.code === 'KB_VAULT_AUTH_FAILED'
    );

    // Tampered ciphertext fails GCM authentication
    const tamperedCipher = { ...v1 };
    const ctBuf = Buffer.from(v1.ciphertext, 'base64');
    ctBuf[0] ^= 0xff;
    tamperedCipher.ciphertext = ctBuf.toString('base64');
    assert.throws(
      () => decryptScryptVault(tamperedCipher, passphrase),
      (err) => err instanceof KeychainError && err.code === 'KB_VAULT_AUTH_FAILED'
    );

    // Tampered auth tag fails GCM authentication
    const tamperedTag = { ...v1 };
    const tagBuf = Buffer.from(v1.tag, 'base64');
    tagBuf[0] ^= 0x01;
    tamperedTag.tag = tagBuf.toString('base64');
    assert.throws(
      () => decryptScryptVault(tamperedTag, passphrase),
      (err) => err instanceof KeychainError && err.code === 'KB_VAULT_AUTH_FAILED'
    );

    // Tampered static wrapKey rejected
    assert.throws(
      () => decryptScryptVault({ ...v1, wrapKey: 'static-not-allowed' }, passphrase),
      (err) => err instanceof KeychainError && err.code === 'KB_VAULT_STATIC_KEY_FORBIDDEN'
    );
  });

  it('writes atomic 0600 vault file, rejects symlinks, and serves unlocked secrets via RAM-only daemon IPC', async () => {
    const tmpDir = makeTempDir('kb-vault-test-');
    try {
      const vaultPath = path.join(tmpDir, 'vault.scrypt.json');
      const daemonRam = new Map();
      const ipcLog = [];
      const mockDaemonIpc = {
        async call(method, params) {
          ipcLog.push(method);
          if (method === 'secret.unlock') {
            for (const [k, v] of Object.entries(params.entries ?? {})) {
              daemonRam.set(k, v);
            }
            return { ok: true };
          }
          if (method === 'secret.get') {
            return { secret: daemonRam.get(params.authRef) ?? null };
          }
          if (method === 'secret.lock') {
            daemonRam.clear();
            return { ok: true };
          }
          throw new Error(`unexpected method ${method}`);
        },
      };

      const mgr = createKeychainManager({
        home: tmpDir,
        platform: 'linux',
        env: {},
        isWsl2: false,
        daemonIpc: mockDaemonIpc,
      });

      assert.equal(mgr.backend.backend, 'linux-scrypt-vault');

      await mgr.setSecret('team-api', 'kb-secret-token-xyz', {
        passphrase: 'vault-passphrase-123',
        N: 16384,
      });

      const stat = fs.lstatSync(vaultPath);
      assert.equal(stat.isFile(), true);
      assert.equal(stat.isSymbolicLink(), false);
      if (process.platform !== 'win32') {
        assert.equal(stat.mode & 0o777, 0o600);
      }
      const onDiskText = fs.readFileSync(vaultPath, 'utf8');
      assert.equal(onDiskText.includes('kb-secret-token-xyz'), false);

      // Lock, then unlock into daemon RAM
      await mgr.lockVault();
      assert.equal(await mgr.getSecret('team-api'), null);

      const unlockRes = await mgr.unlockVault('vault-passphrase-123');
      assert.equal(unlockRes.ok, true);
      assert.equal(unlockRes.storedInDaemonRam, true);
      assert.equal(await mgr.getSecret('team-api'), 'kb-secret-token-xyz');

      await mgr.lockVault();
      assert.equal(await mgr.getSecret('team-api'), null);
      assert.ok(ipcLog.includes('secret.unlock'));
      assert.ok(ipcLog.includes('secret.get'));
      assert.ok(ipcLog.includes('secret.lock'));

      // MCP stdio mode strictly forbids interactive vault unlock prompts
      const mcpMgr = createKeychainManager({
        home: tmpDir,
        platform: 'linux',
        env: {},
        isWsl2: false,
        mcpStdio: true,
      });
      await assert.rejects(
        () => mcpMgr.unlockVault('vault-passphrase-123'),
        (err) => err instanceof KeychainError && err.code === 'KB_NO_MCP_STDIO_PROMPT'
      );

      // Symlink vault file rejected via lstat on read & write
      const realTarget = path.join(tmpDir, 'real.json');
      fs.writeFileSync(realTarget, '{}', 'utf8');
      const linkPath = path.join(tmpDir, 'vault-link.json');
      fs.symlinkSync(realTarget, linkPath);

      assert.throws(
        () => readScryptVaultFile(linkPath),
        (err) => err instanceof KeychainError && err.code === 'KB_VAULT_SYMLINK_FORBIDDEN'
      );
      assert.throws(
        () => writeScryptVaultFile(linkPath, encryptScryptVault({ a: 'b' }, 'pw', { N: 16384 })),
        (err) => err instanceof KeychainError && err.code === 'KB_VAULT_SYMLINK_FORBIDDEN'
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('PA-028: Custom CA bundle validation & NODE_EXTRA_CA_CERTS', () => {
  it('validates real PEM X.509 CA bundle, builds Git CA env, rejects symlinks and rejectUnauthorized: false', () => {
    const tmpDir = makeTempDir('kb-ca-test-');
    try {
      const caPath = path.join(tmpDir, 'corp-ca.pem');
      const pem = generateSelfSignedCertPem();
      fs.writeFileSync(caPath, pem, { encoding: 'utf8', mode: 0o644 });

      const verified = verifyCaBundleFile(caPath);
      assert.equal(verified.ok, true);
      assert.equal(verified.certCount, 1);
      assert.equal(verified.expiredCount, 0);

      const resolved = resolveCaBundle({ env: { NODE_EXTRA_CA_CERTS: caPath } });
      assert.equal(resolved.configured, true);
      assert.equal(resolved.caFile, path.resolve(caPath));
      assert.equal(resolved.tls.rejectUnauthorized, true);
      assert.ok(Buffer.isBuffer(resolved.tls.ca));

      const gitEnv = buildGitCaEnv({ env: { NODE_EXTRA_CA_CERTS: caPath } });
      assert.equal(gitEnv.NODE_EXTRA_CA_CERTS, path.resolve(caPath));
      assert.equal(gitEnv.GIT_SSL_CAINFO, path.resolve(caPath));

      // Reject disabling TLS verification
      assert.throws(
        () => resolveCaBundle({ rejectUnauthorized: false }),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_INSECURE_TLS'
      );

      // Reject symlink CA bundle
      const symlinkCa = path.join(tmpDir, 'symlink-ca.pem');
      fs.symlinkSync(caPath, symlinkCa);
      assert.throws(
        () => verifyCaBundleFile(symlinkCa),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_SYMLINK_FORBIDDEN'
      );

      // Reject invalid PEM
      const badPem = path.join(tmpDir, 'bad.pem');
      fs.writeFileSync(badPem, 'not a certificate\n', 'utf8');
      assert.throws(
        () => verifyCaBundleFile(badPem),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_INVALID_PEM'
      );

      // Detect expired certificate
      const expiredPath = path.join(tmpDir, 'expired-ca.pem');
      const expiredPem = generateSelfSignedCertPem({
        notBefore: new Date('2020-01-01T00:00:00Z'),
        notAfter: new Date('2021-01-01T00:00:00Z'),
      });
      fs.writeFileSync(expiredPath, expiredPem, 'utf8');
      const expiredCheck = verifyCaBundleFile(expiredPath);
      assert.equal(expiredCheck.certCount, 1);
      assert.equal(expiredCheck.expiredCount, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('PA-028 security regressions: Windows Credential Manager P/Invoke & vault bounds', () => {
  it('uses in-process Advapi32 p/invoke for win32/wsl2 set/get/delete without cmdkey or argv secret leaks', async () => {
    const secretVal = 'kb-win-secret-value-42';
    for (const cfg of [
      { platform: 'win32', env: {} },
      { platform: 'linux', env: { WSL_DISTRO_NAME: 'Ubuntu', WSL_INTEROP: '/run/WSL/1' } },
    ]) {
      const calls = [];
      const mockExecFile = (bin, args, opts, cb) => {
        const child = new EventEmitter();
        const stdin = new PassThrough();
        let stdinText = '';
        stdin.on('data', (chunk) => {
          stdinText += chunk.toString('utf8');
        });
        stdin.on('end', () => {
          calls.push({ bin, args, opts, stdinText });
          if (stdinText.includes('[KbCred]::Read')) {
            cb(null, secretVal, '');
          } else {
            cb(null, '', '');
          }
        });
        child.stdin = stdin;
        return child;
      };

      const mgr = createKeychainManager({ ...cfg, execFile: mockExecFile });
      await mgr.setSecret('win-ref', secretVal);
      const got = await mgr.getSecret('win-ref');
      assert.equal(got, secretVal);
      await mgr.deleteSecret('win-ref');

      assert.equal(calls.length, 3);
      const setCall = calls[0];
      const getCall = calls[1];
      const delCall = calls[2];
      assert.equal(setCall.opts.shell, false);
      assert.equal(setCall.opts.windowsHide, true);
      assert.equal(
        setCall.args.some((a) => String(a).includes(secretVal)),
        false,
        'secret must never appear in argv'
      );
      assert.equal(setCall.opts.env.KB_CRED_SECRET, secretVal);
      assert.equal(/cmdkey/i.test(setCall.stdinText), false);
      assert.ok(setCall.stdinText.includes('Add-Type'));
      assert.ok(setCall.stdinText.includes('Advapi32.dll'));
      assert.ok(setCall.stdinText.includes('CredWriteW'));
      assert.ok(setCall.stdinText.includes('CredFree'));
      assert.ok(getCall.stdinText.includes('CredReadW'));
      assert.ok(getCall.stdinText.includes('1168'));
      assert.ok(getCall.stdinText.includes('UTF8'));
      assert.equal(getCall.opts.env.KB_CRED_SECRET, undefined);
      assert.ok(delCall.stdinText.includes('CredDeleteW'));
      assert.equal(
        calls.some((c) => /cmdkey/i.test(c.stdinText) || c.args.some((a) => /cmdkey/i.test(String(a)))),
        false
      );
    }
  });

  it('rejects unbounded scrypt N/r/p and 32-bit power-of-two wraparound DoS parameters', () => {
    for (const bad of [
      { N: 3 * 2 ** 32 },
      { N: 2 ** 32 },
      { N: 2 ** 20 },
      { N: 16384, r: 64, p: 1 },
      { N: 16384, r: 8, p: 16 },
      { N: 131072, r: 32, p: 1 },
      { N: 16385, r: 8, p: 1 },
    ]) {
      assert.throws(
        () => encryptScryptVault({ a: 'b' }, 'passphrase', bad),
        (err) => err instanceof KeychainError && err.code === 'KB_VAULT_WEAK_KDF'
      );
    }

    const v = encryptScryptVault({ a: 'b' }, 'passphrase', { N: 16384 });
    assert.throws(
      () =>
        decryptScryptVault(
          { ...v, params: { ...v.params, N: 3 * 2 ** 32 } },
          'passphrase'
        ),
      (err) => err instanceof KeychainError && err.code === 'KB_VAULT_WEAK_KDF'
    );
  });

  it('rejects newline/CR in secrets and prototype-polluting authRef names', async () => {
    const mgr = createKeychainManager({
      platform: 'darwin',
      env: {},
      execFile() {
        throw new Error('execFile must not be called for invalid inputs');
      },
    });
    for (const badSecret of ['line1\nline2', 'line1\rline2', 'line1\r\nline2']) {
      await assert.rejects(
        () => mgr.setSecret('safe-ref', badSecret),
        (err) => err instanceof KeychainError && err.code === 'KB_KEYCHAIN_INVALID_SECRET'
      );
    }
    for (const badRef of ['__proto__', 'constructor', 'prototype']) {
      await assert.rejects(
        () => mgr.setSecret(badRef, 'safe-secret'),
        (err) => err instanceof KeychainError && err.code === 'KB_KEYCHAIN_INVALID_REF'
      );
      await assert.rejects(
        () => mgr.getSecret(badRef),
        (err) => err instanceof KeychainError && err.code === 'KB_KEYCHAIN_INVALID_REF'
      );
      await assert.rejects(
        () => mgr.deleteSecret(badRef),
        (err) => err instanceof KeychainError && err.code === 'KB_KEYCHAIN_INVALID_REF'
      );
    }
  });
});

describe('PA-028 security regressions: CA bundle PEM marker & validity checks', () => {
  it('rejects private key headers, mismatched BEGIN/END markers, and future-dated certificates', async () => {
    const tmpDir = makeTempDir('kb-ca-reg-');
    try {
      const validPem = generateSelfSignedCertPem();
      const goodPath = path.join(tmpDir, 'good.pem');
      fs.writeFileSync(goodPath, validPem, 'utf8');

      const privateHeader = ['-----' + 'BEGIN ', ['PRIVATE', 'KEY'].join(' '), '-----'].join('');
      const keyHeaderPath = path.join(tmpDir, 'private.pem');
      fs.writeFileSync(keyHeaderPath, `${validPem}${privateHeader}\nAAAA\n`, 'utf8');
      assert.throws(
        () => verifyCaBundleFile(keyHeaderPath),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_PRIVATE_KEY_FORBIDDEN'
      );

      const beginMarker = '-----BEGIN CERTIFICATE-----';
      const endMarker = '-----END CERTIFICATE-----';
      const missingEndPath = path.join(tmpDir, 'missing-end.pem');
      fs.writeFileSync(missingEndPath, `${beginMarker}\nAAAA\n`, 'utf8');
      assert.throws(
        () => verifyCaBundleFile(missingEndPath),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_INVALID_PEM'
      );

      const extraEndPath = path.join(tmpDir, 'extra-end.pem');
      fs.writeFileSync(extraEndPath, `${validPem}${endMarker}\n`, 'utf8');
      assert.throws(
        () => verifyCaBundleFile(extraEndPath),
        (err) => err instanceof CaTrustError && err.code === 'KB_CA_INVALID_PEM'
      );

      const futurePath = path.join(tmpDir, 'future.pem');
      const futurePem = generateSelfSignedCertPem({
        notBefore: new Date(Date.now() + 86_400_000),
        notAfter: new Date(Date.now() + 172_800_000),
      });
      fs.writeFileSync(futurePath, futurePem, 'utf8');
      const futureCheck = verifyCaBundleFile(futurePath);
      assert.equal(futureCheck.notYetValidCount, 1);
      const doc = await checkDoc06CaTrust({ caFile: futurePath });
      assert.equal(doc.status, 'fail');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
