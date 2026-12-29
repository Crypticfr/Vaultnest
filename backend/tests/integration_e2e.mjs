/**
 * Real TypeScript-crypto <-> Python FastAPI end-to-end integration test suite.
 *
 * Uses the compiled TypeScript modules (dist/src/crypto, dist/src/storage)
 * directly with ZERO mocked crypto, an isolated temp storage directory, a real
 * SQLite database, and a live Uvicorn server bound to 127.0.0.1 on a free port.
 *
 * Run from repo root (after `npm run build`):
 *   node --test backend/tests/integration_e2e.mjs
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CHUNK_SIZE,
  CONTAINER_HEADER_BYTES,
  CHUNK_RECORD_HEADER_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  deriveKeysFromPassword,
  fromBase64Strict,
  initCrypto,
  initializeVaultRecord,
  toBase64,
  unlockMasterKeyWithPassword,
  unlockMasterKeyWithRecoveryKey,
  zeroize,
} from "../../dist/src/crypto/index.js";
import {
  decryptFileFromVault,
  encryptFileToVault,
  getVaultPaths,
} from "../../dist/src/storage/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const BACKEND_DIR = path.resolve(REPO_ROOT, "backend");
const VENV_PYTHON = path.join(BACKEND_DIR, ".venv", "bin", "python3");
const PYTHON_BIN = fs.existsSync(VENV_PYTHON) ? VENV_PYTHON : "python3";

const MAX_UPLOAD_BYTES = 60 * 1024 * 1024; // 60 MiB cap for boundary + 50 MiB tests
const ENCRYPTED_OVERHEAD_PER_CHUNK = CHUNK_RECORD_HEADER_BYTES + NONCE_BYTES + TAG_BYTES; // 45 B
const SALT_BYTES = 16;

function calcEncryptedSize(plaintextBytes) {
  const chunkCount = plaintextBytes === 0 ? 1 : Math.ceil(plaintextBytes / CHUNK_SIZE);
  return CONTAINER_HEADER_BYTES + plaintextBytes + chunkCount * ENCRYPTED_OVERHEAD_PER_CHUNK;
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      server.close(() => resolve(addr.port));
    });
  });
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function writeTestFile(filePath, sizeBytes, seedPrefix = "") {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createWriteStream(filePath);
    stream.on("error", reject);
    stream.on("finish", () => resolve(hash.digest("hex")));

    let remaining = sizeBytes;
    let first = true;
    const block = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < block.length; i++) {
      block[i] = (i * 31 + 17) & 0xff;
    }

    function writeNext() {
      while (remaining > 0) {
        let chunk;
        if (first && seedPrefix) {
          first = false;
          const prefixBuf = Buffer.from(seedPrefix, "utf8");
          if (remaining <= prefixBuf.length) {
            chunk = prefixBuf.subarray(0, remaining);
          } else {
            const copyLen = Math.min(remaining, block.length);
            chunk = Buffer.from(block.subarray(0, copyLen));
            prefixBuf.copy(chunk, 0);
          }
        } else {
          const take = Math.min(remaining, block.length);
          chunk = block.subarray(0, take);
        }
        hash.update(chunk);
        remaining -= chunk.length;
        if (!stream.write(chunk)) {
          stream.once("drain", writeNext);
          return;
        }
      }
      stream.end();
    }
    writeNext();
  });
}

function extractCookie(response) {
  const setCookie = response.headers.get("set-cookie");
  if (!setCookie) return null;
  const match = /^vn_session=([^;]+)/.exec(setCookie);
  return match ? `vn_session=${match[1]}` : null;
}

async function runPython(code, envExtra = {}) {
  const res = spawnSync(PYTHON_BIN, ["-B", "-c", code], {
    cwd: BACKEND_DIR,
    env: { ...process.env, ...envExtra },
    encoding: "utf8",
  });
  if (res.status !== 0) {
    throw new Error(`Python helper failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout;
}

function searchDirectoryForNeedles(dirPath, needles) {
  const hits = [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      hits.push(...searchDirectoryForNeedles(full, needles));
    } else if (entry.isFile()) {
      const buf = fs.readFileSync(full);
      for (const { label, bytes } of needles) {
        if (bytes.length > 0 && buf.includes(bytes)) {
          hits.push(`${label} found in ${entry.name}`);
        }
      }
    }
  }
  return hits;
}

async function startBackend({ storageDir, port, maxUploadBytes = MAX_UPLOAD_BYTES, allowSignup = true }) {
  let logs = "";
  const proc = spawn(PYTHON_BIN, ["-B", "-m", "vaultnest_api"], {
    cwd: BACKEND_DIR,
    env: {
      ...process.env,
      VAULTNEST_STORAGE_DIR: storageDir,
      VAULTNEST_PORT: String(port),
      VAULTNEST_MAX_UPLOAD_BYTES: String(maxUploadBytes),
      VAULTNEST_ALLOW_SIGNUP: allowSignup ? "true" : "false",
      VAULTNEST_DEFAULT_QUOTA_BYTES: String(512 * 1024 * 1024),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout.on("data", (d) => {
    logs += d.toString("utf8");
  });
  proc.stderr.on("data", (d) => {
    logs += d.toString("utf8");
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 10_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`Uvicorn exited early (${proc.exitCode}):\n${logs}`);
    }
    try {
      const r = await fetch(`${baseUrl}/auth/me`);
      if (r.status === 401) {
        ready = true;
        break;
      }
    } catch {
      // Wait for socket bind
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  if (!ready) {
    proc.kill("SIGTERM");
    throw new Error(`Uvicorn did not start within 10s:\n${logs}`);
  }

  return {
    baseUrl,
    getLogs: () => logs,
    async stop() {
      if (proc.exitCode !== null) return;
      proc.kill("SIGTERM");
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          proc.kill("SIGKILL");
          resolve();
        }, 5_000);
        proc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
  };
}

function makeAccount(username, password) {
  const { vault, recoveryKeyFormatted } = initializeVaultRecord(password);
  const salt = fromBase64Strict(vault.kdf.salt, SALT_BYTES);
  const { authKey, wrapKey } = deriveKeysFromPassword(
    password,
    salt,
    vault.kdf.opslimit,
    vault.kdf.memlimit
  );
  const authKeyB64 = toBase64(authKey);
  const wrapKeyCopy = Buffer.from(wrapKey);
  const authKeyCopy = Buffer.from(authKey);
  const masterKey = unlockMasterKeyWithPassword(vault, password);
  const masterKeyCopy = Buffer.from(masterKey);
  const recoveredMasterKey = unlockMasterKeyWithRecoveryKey(vault, recoveryKeyFormatted);
  assert.deepEqual(recoveredMasterKey, masterKey);
  zeroize(recoveredMasterKey, authKey, wrapKey);
  return {
    username,
    password,
    vault,
    recoveryKeyFormatted,
    authKeyB64,
    authKeyCopy,
    wrapKeyCopy,
    masterKey,
    masterKeyCopy,
  };
}

async function uploadPair(baseUrl, cookie, encPath, metaPath, fileId) {
  const encBytes = await fsp.readFile(encPath);
  const metaBytes = await fsp.readFile(metaPath);
  const form = new FormData();
  form.append("enc", new Blob([encBytes]), `${fileId}.enc`);
  form.append("meta", new Blob([metaBytes]), `${fileId}.meta.json`);
  return fetch(`${baseUrl}/files`, {
    method: "POST",
    headers: { Cookie: cookie },
    body: form,
  });
}

describe("VaultNest TypeScript <-> FastAPI end-to-end integration", () => {
  let tmpRoot;
  let storageDir;
  let port;
  let server;
  let alice;
  let bob;
  let aliceCookie;
  let bobCookie;

  before(async () => {
    await initCrypto();
    tmpRoot = await fsp.mkdtemp(path.join(os.tmpdir(), "vaultnest-e2e-"));
    storageDir = path.join(tmpRoot, "storage");
    port = await getFreePort();
    server = await startBackend({ storageDir, port });
    alice = makeAccount("alice_e2e", "correct horse battery staple!");
    bob = makeAccount("bob_e2e", "another strong passphrase 99!");
  });

  after(async () => {
    if (alice) zeroize(alice.masterKey);
    if (bob) zeroize(bob.masterKey);
    if (server) await server.stop();
    if (tmpRoot) await fsp.rm(tmpRoot, { recursive: true, force: true });
  });

  it("registers, logs out, performs 2-step login, persists sessions, and never stores raw secrets", async () => {
    // Register Alice & Bob
    const regAlice = await fetch(`${server.baseUrl}/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: alice.username,
        accountId: alice.vault.accountId,
        kdf: alice.vault.kdf,
        authKey: alice.authKeyB64,
        passwordWrappedMasterKey: alice.vault.passwordWrappedMasterKey,
        recoveryWrappedMasterKey: alice.vault.recoveryWrappedMasterKey,
      }),
    });
    assert.equal(regAlice.status, 201, await regAlice.clone().text());
    aliceCookie = extractCookie(regAlice);
    assert.ok(aliceCookie);

    const regBob = await fetch(`${server.baseUrl}/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: bob.username,
        accountId: bob.vault.accountId,
        kdf: bob.vault.kdf,
        authKey: bob.authKeyB64,
        passwordWrappedMasterKey: bob.vault.passwordWrappedMasterKey,
        recoveryWrappedMasterKey: bob.vault.recoveryWrappedMasterKey,
      }),
    });
    assert.equal(regBob.status, 201);
    bobCookie = extractCookie(regBob);
    assert.ok(bobCookie);

    // Session persistence across requests
    const me1 = await fetch(`${server.baseUrl}/auth/me`, { headers: { Cookie: aliceCookie } });
    assert.equal(me1.status, 200);
    assert.equal((await me1.json()).accountId, alice.vault.accountId);

    // Logout invalidates session
    const out = await fetch(`${server.baseUrl}/auth/logout`, {
      method: "POST",
      headers: { Cookie: aliceCookie },
    });
    assert.equal(out.status, 200);
    const meAfterLogout = await fetch(`${server.baseUrl}/auth/me`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(meAfterLogout.status, 401);

    // 2-step login using real TS KDF derivation
    const paramsResp = await fetch(`${server.baseUrl}/auth/login/params`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: alice.username }),
    });
    assert.equal(paramsResp.status, 200);
    const paramsBody = await paramsResp.json();
    assert.equal(paramsBody.accountId, alice.vault.accountId);
    const derived = deriveKeysFromPassword(
      alice.password,
      fromBase64Strict(paramsBody.kdf.salt, SALT_BYTES),
      paramsBody.kdf.opslimit,
      paramsBody.kdf.memlimit
    );
    const loginResp = await fetch(`${server.baseUrl}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: alice.username, authKey: toBase64(derived.authKey) }),
    });
    zeroize(derived.authKey, derived.wrapKey);
    assert.equal(loginResp.status, 200);
    const loginBody = await loginResp.json();
    aliceCookie = extractCookie(loginResp);
    assert.ok(aliceCookie);

    // Unlock masterKey locally using account envelopes returned by the API
    const unlocked = unlockMasterKeyWithPassword(
      {
        version: 1,
        accountId: loginBody.accountId,
        cipher: "xchacha20-poly1305-ietf",
        kdf: paramsBody.kdf,
        passwordWrappedMasterKey: loginBody.passwordWrappedMasterKey,
        recoveryWrappedMasterKey: loginBody.recoveryWrappedMasterKey,
        createdAt: alice.vault.createdAt,
        updatedAt: alice.vault.updatedAt,
      },
      alice.password
    );
    assert.deepEqual(Buffer.from(unlocked), alice.masterKeyCopy);
    zeroize(unlocked);

    // Expired session rejected
    const expiredCookie = "vn_session=expired-test-token";
    const expiredHash = crypto.createHash("sha256").update("expired-test-token").digest("hex");
    await runPython(`
from contextlib import closing
from pathlib import Path
from vaultnest_storage import db
with closing(db.connect(Path(${JSON.stringify(storageDir)}))) as conn:
    db.create_session(conn, ${JSON.stringify(expiredHash)}, ${JSON.stringify(alice.vault.accountId)}, "2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z")
`);
    const expResp = await fetch(`${server.baseUrl}/auth/me`, {
      headers: { Cookie: expiredCookie },
    });
    assert.equal(expResp.status, 401);

    // Confirm raw secrets never appear on disk in storage/ or server logs
    const secretNeedles = [
      { label: "alice password", bytes: Buffer.from(alice.password, "utf8") },
      { label: "alice recoveryKey", bytes: Buffer.from(alice.recoveryKeyFormatted, "utf8") },
      { label: "alice raw authKey", bytes: alice.authKeyCopy },
      { label: "alice b64 authKey", bytes: Buffer.from(alice.authKeyB64, "utf8") },
      { label: "alice raw wrapKey", bytes: alice.wrapKeyCopy },
      { label: "alice b64 wrapKey", bytes: Buffer.from(toBase64(alice.wrapKeyCopy), "utf8") },
      { label: "alice raw masterKey", bytes: alice.masterKeyCopy },
      { label: "alice b64 masterKey", bytes: Buffer.from(toBase64(alice.masterKeyCopy), "utf8") },
    ];
    assert.deepEqual(searchDirectoryForNeedles(storageDir, secretNeedles), []);
    const logBuf = Buffer.from(server.getLogs(), "utf8");
    for (const needle of secretNeedles) {
      assert.equal(logBuf.includes(needle.bytes), false, `Log leaked ${needle.label}`);
    }
  });

  it("round-trips 0B..50MiB and exact upload-limit boundaries, enforces isolation and persistence across restart", async () => {
    const clientVaultDir = path.join(tmpRoot, "alice_vault");
    const restoreVaultDir = path.join(tmpRoot, "alice_restore_vault");
    const outDir = path.join(tmpRoot, "alice_out");
    const srcDir = path.join(tmpRoot, "src_files");
    await fsp.mkdir(srcDir, { recursive: true });
    await fsp.mkdir(outDir, { recursive: true });
    await fsp.mkdir(path.join(restoreVaultDir, "files"), { recursive: true });
    const clientVault = getVaultPaths(clientVaultDir);
    const restoreVault = getVaultPaths(restoreVaultDir);

    const nearLimitPlaintext = MAX_UPLOAD_BYTES - (CONTAINER_HEADER_BYTES + Math.ceil(MAX_UPLOAD_BYTES / CHUNK_SIZE) * ENCRYPTED_OVERHEAD_PER_CHUNK);
    assert.equal(calcEncryptedSize(nearLimitPlaintext), MAX_UPLOAD_BYTES);

    const sizes = [
      ["empty-0b.txt", 0],
      ["one-byte.bin", 1],
      ["one-kib.bin", 1024],
      ["4mib-minus-1.bin", CHUNK_SIZE - 1],
      ["4mib-exact.bin", CHUNK_SIZE],
      ["4mib-plus-1.bin", CHUNK_SIZE + 1],
      ["8mib-plus-1.bin", 2 * CHUNK_SIZE + 1],
      ["50mib.bin", 50 * 1024 * 1024],
      ["near-limit.bin", nearLimitPlaintext],
    ];

    let isolatedId = null;
    let isolatedSize = 0;

    for (const [filename, sizeBytes] of sizes) {
      const secretMarker = sizeBytes >= 32 ? `TOPSECRET-MARKER-${filename}` : "";
      const srcPath = path.join(srcDir, filename);
      const origSha = await writeTestFile(srcPath, sizeBytes, secretMarker);

      const encRes = await encryptFileToVault(srcPath, clientVault, alice.masterKey);
      const encPath = path.join(clientVault.filesDir, `${encRes.fileId}.enc`);
      const metaPath = path.join(clientVault.filesDir, `${encRes.fileId}.meta.json`);
      const up = await uploadPair(server.baseUrl, aliceCookie, encPath, metaPath, encRes.fileId);
      assert.equal(up.status, 201, `Upload failed for ${filename}: ${await up.clone().text()}`);
      const upJson = await up.json();
      assert.equal(upJson.fileId, encRes.fileId);

      // Verify server stores no plaintext filename or plaintext marker on disk
      const needles = [{ label: `filename:${filename}`, bytes: Buffer.from(filename, "utf8") }];
      if (secretMarker) {
        needles.push({ label: `marker:${filename}`, bytes: Buffer.from(secretMarker, "utf8") });
      }
      assert.deepEqual(searchDirectoryForNeedles(storageDir, needles), []);

      // Verify listed for Alice
      const listResp = await fetch(`${server.baseUrl}/files`, { headers: { Cookie: aliceCookie } });
      assert.equal(listResp.status, 200);
      assert.ok((await listResp.json()).files.some((f) => f.fileId === encRes.fileId));

      // Download & decrypt with real TS crypto
      const dlEnc = await fetch(`${server.baseUrl}/files/${encRes.fileId}`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(dlEnc.status, 200);
      const dlMeta = await fetch(`${server.baseUrl}/files/${encRes.fileId}/meta`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(dlMeta.status, 200);

      await fsp.writeFile(
        path.join(restoreVault.filesDir, `${encRes.fileId}.enc`),
        Buffer.from(await dlEnc.arrayBuffer())
      );
      await fsp.writeFile(
        path.join(restoreVault.filesDir, `${encRes.fileId}.meta.json`),
        Buffer.from(await dlMeta.arrayBuffer())
      );

      const decRes = await decryptFileFromVault(encRes.fileId, restoreVault, alice.masterKey, outDir);
      assert.equal(decRes.filename, filename);
      const decSha = await sha256File(decRes.outputPath);
      assert.equal(decSha, origSha, `SHA-256 mismatch for ${filename}`);

      // Keep one file for isolation & restart checks; delete others immediately to keep /tmp lean.
      if (filename === "one-kib.bin") {
        isolatedId = encRes.fileId;
        isolatedSize = upJson.storedSize + upJson.metaSize;
      } else {
        const del = await fetch(`${server.baseUrl}/files/${encRes.fileId}`, {
          method: "DELETE",
          headers: { Cookie: aliceCookie },
        });
        assert.equal(del.status, 200);
        await fsp.unlink(decRes.outputPath);
        await fsp.unlink(encPath);
        await fsp.unlink(metaPath);
      }
    }

    // Above upload limit (1 byte over encrypted limit) -> 413
    const overPath = path.join(srcDir, "over-limit.bin");
    await writeTestFile(overPath, nearLimitPlaintext + 1);
    const overEnc = await encryptFileToVault(overPath, clientVault, alice.masterKey);
    const overResp = await uploadPair(
      server.baseUrl,
      aliceCookie,
      path.join(clientVault.filesDir, `${overEnc.fileId}.enc`),
      path.join(clientVault.filesDir, `${overEnc.fileId}.meta.json`),
      overEnc.fileId
    );
    assert.equal(overResp.status, 413);
    await fsp.unlink(overPath);

    // Multi-user isolation: Bob cannot see/download/delete Alice's file or change usage
    assert.ok(isolatedId);
    assert.deepEqual(
      (await (await fetch(`${server.baseUrl}/files`, { headers: { Cookie: bobCookie } })).json()).files,
      []
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/files/${isolatedId}`, { headers: { Cookie: bobCookie } })).status,
      404
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/files/${isolatedId}/meta`, { headers: { Cookie: bobCookie } })).status,
      404
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/files/${isolatedId}`, { method: "DELETE", headers: { Cookie: bobCookie } })).status,
      404
    );
    const aliceMeBeforeRestart = await (
      await fetch(`${server.baseUrl}/auth/me`, { headers: { Cookie: aliceCookie } })
    ).json();
    assert.equal(aliceMeBeforeRestart.usedBytes, isolatedSize);

    // Backend restart preserves account, session, and file data
    await server.stop();
    port = await getFreePort();
    server = await startBackend({ storageDir, port });
    const aliceMeAfterRestart = await (
      await fetch(`${server.baseUrl}/auth/me`, { headers: { Cookie: aliceCookie } })
    ).json();
    assert.equal(aliceMeAfterRestart.usedBytes, isolatedSize);
    const dlAfterRestart = await fetch(`${server.baseUrl}/files/${isolatedId}`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(dlAfterRestart.status, 200);

    // Cleanup isolated file and verify usedBytes drops to 0
    const delIso = await fetch(`${server.baseUrl}/files/${isolatedId}`, {
      method: "DELETE",
      headers: { Cookie: aliceCookie },
    });
    assert.equal(delIso.status, 200);
    const aliceMeFinal = await (
      await fetch(`${server.baseUrl}/auth/me`, { headers: { Cookie: aliceCookie } })
    ).json();
    assert.equal(aliceMeFinal.usedBytes, 0);
  });

  it("handles reliability errors, corruption, interrupted transfers, legacy migration failure, and repeated imports", async () => {
    const clientVault = getVaultPaths(path.join(tmpRoot, "reliability_vault"));
    const src = path.join(tmpRoot, "rel.txt");
    await fsp.writeFile(src, Buffer.from("reliability payload data 123456"));
    const enc = await encryptFileToVault(src, clientVault, alice.masterKey);
    const encPath = path.join(clientVault.filesDir, `${enc.fileId}.enc`);
    const metaPath = path.join(clientVault.filesDir, `${enc.fileId}.meta.json`);

    // 1. Truncated multipart upload -> 400, no committed entry
    const boundary = "rel-trunc-boundary";
    const metaBuf = await fsp.readFile(metaPath);
    const encBuf = await fsp.readFile(encPath);
    const truncated = Buffer.concat([
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="meta"; filename="a.meta.json"\r\n\r\n`),
      metaBuf,
      Buffer.from(`\r\n--${boundary}\r\nContent-Disposition: form-data; name="enc"; filename="a.enc"\r\n\r\n`),
      encBuf.subarray(0, 40),
    ]);
    const truncResp = await fetch(`${server.baseUrl}/files`, {
      method: "POST",
      headers: { Cookie: aliceCookie, "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body: truncated,
    });
    assert.equal(truncResp.status, 400);

    // 2. Invalid metadata -> 400
    const badMetaForm = new FormData();
    badMetaForm.append("enc", new Blob([encBuf]), `${enc.fileId}.enc`);
    badMetaForm.append("meta", new Blob([Buffer.from("{not-json")]), `${enc.fileId}.meta.json`);
    const badMetaResp = await fetch(`${server.baseUrl}/files`, {
      method: "POST",
      headers: { Cookie: aliceCookie },
      body: badMetaForm,
    });
    assert.equal(badMetaResp.status, 400);

    // 3. Valid upload followed by duplicate -> 409
    assert.equal((await uploadPair(server.baseUrl, aliceCookie, encPath, metaPath, enc.fileId)).status, 201);
    assert.equal((await uploadPair(server.baseUrl, aliceCookie, encPath, metaPath, enc.fileId)).status, 409);

    // 4. Interrupted download (destroy socket mid-response) leaves server healthy
    await new Promise((resolve) => {
      const req = http.get(`${server.baseUrl}/files/${enc.fileId}`, { headers: { Cookie: aliceCookie } }, (res) => {
        res.once("data", () => {
          req.destroy();
          resolve();
        });
      });
      req.on("error", () => resolve());
    });
    assert.equal(
      (await fetch(`${server.baseUrl}/auth/me`, { headers: { Cookie: aliceCookie } })).status,
      200
    );

    // 5. Corrupted .enc on disk -> aborted incomplete body
    const serverEncPath = path.join(storageDir, "files", `${enc.fileId}.enc`);
    const origServerEnc = await fsp.readFile(serverEncPath);
    const corrupted = Buffer.from(origServerEnc);
    corrupted[corrupted.length - 1] ^= 0xff;
    await fsp.writeFile(serverEncPath, corrupted);
    await assert.rejects(async () => {
      const r = await fetch(`${server.baseUrl}/files/${enc.fileId}`, {
        headers: { Cookie: aliceCookie },
      });
      await r.arrayBuffer();
    });

    // 6. Missing .enc on disk -> 500 before headers
    await fsp.unlink(serverEncPath);
    const missResp = await fetch(`${server.baseUrl}/files/${enc.fileId}`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(missResp.status, 500);
    await fsp.writeFile(serverEncPath, origServerEnc);

    // 7. Quota exhaustion -> 507
    await runPython(`
from contextlib import closing
from pathlib import Path
from vaultnest_storage import db
with closing(db.connect(Path(${JSON.stringify(storageDir)}))) as conn:
    with conn:
        conn.execute("UPDATE users SET quota_bytes = 100 WHERE user_id = ?", (${JSON.stringify(bob.vault.accountId)},))
`);
    const qEnc = await encryptFileToVault(src, clientVault, bob.masterKey);
    const qResp = await uploadPair(
      server.baseUrl,
      bobCookie,
      path.join(clientVault.filesDir, `${qEnc.fileId}.enc`),
      path.join(clientVault.filesDir, `${qEnc.fileId}.meta.json`),
      qEnc.fileId
    );
    assert.equal(qResp.status, 507);

    // 8. Legacy migration failure (unowned v1 rows without --owner)
    const legacyDbDir = path.join(tmpRoot, "legacy_v1_dir");
    await fsp.mkdir(legacyDbDir, { recursive: true });
    await runPython(`
from contextlib import closing
from pathlib import Path
import sqlite3
with closing(sqlite3.connect(Path(${JSON.stringify(legacyDbDir)}) / "vaultnest.db")) as c:
    with c:
        c.execute("CREATE TABLE files (file_id TEXT PRIMARY KEY, stored_size INTEGER NOT NULL, sha256 TEXT NOT NULL, meta_size INTEGER NOT NULL, meta_sha256 TEXT NOT NULL, uploaded_at TEXT NOT NULL) STRICT")
        c.execute("INSERT INTO files VALUES (?, 10, ?, 10, ?, '2026-01-01T00:00:00Z')", ("a"*32, "b"*64, "c"*64))
`);
    const migFail = spawnSync(
      PYTHON_BIN,
      ["-B", "-m", "vaultnest_storage", "migrate", "--storage-dir", legacyDbDir],
      { cwd: BACKEND_DIR, encoding: "utf8" }
    );
    assert.equal(migFail.status, 1);
    assert.match(migFail.stderr, /MIGRATION_ERROR/);

    // 9. Repeated legacy import (idempotent duplicate skip)
    const recDir = path.join(storageDir, "records");
    await fsp.mkdir(recDir, { recursive: true });
    const legacyMetaBuf = await fsp.readFile(metaPath);
    const recJson = {
      fileId: enc.fileId,
      storedSize: origServerEnc.length,
      sha256: crypto.createHash("sha256").update(origServerEnc).digest("hex"),
      metaSize: legacyMetaBuf.length,
      metaSha256: crypto.createHash("sha256").update(legacyMetaBuf).digest("hex"),
      uploadedAt: "2026-12-20T00:00:00Z",
    };
    await fsp.writeFile(path.join(recDir, `${enc.fileId}.server.json`), JSON.stringify(recJson));
    const imp1 = spawnSync(
      PYTHON_BIN,
      ["-B", "-m", "vaultnest_storage", "import-legacy", "--owner", alice.vault.accountId, "--storage-dir", storageDir],
      { cwd: BACKEND_DIR, encoding: "utf8" }
    );
    assert.equal(imp1.status, 0, imp1.stderr);
    assert.match(imp1.stdout, /Skipped duplicates:\s+1/);
    const imp2 = spawnSync(
      PYTHON_BIN,
      ["-B", "-m", "vaultnest_storage", "import-legacy", "--owner", alice.vault.accountId, "--storage-dir", storageDir],
      { cwd: BACKEND_DIR, encoding: "utf8" }
    );
    assert.equal(imp2.status, 0, imp2.stderr);
    assert.match(imp2.stdout, /Imported:\s+0/);
    assert.match(imp2.stdout, /Skipped duplicates:\s+1/);

    // Clean up reliability test file
    assert.equal(
      (await fetch(`${server.baseUrl}/files/${enc.fileId}`, { method: "DELETE", headers: { Cookie: aliceCookie } })).status,
      200
    );
  });
});
