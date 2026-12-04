/* =========================================================================
   BlueWallet decrypt core.

   Runs fully locally. BlueWallet encrypts its storage with a password and
   stores it as one or more "buckets" (plausible-deniability allows several,
   each with its own password). Two on-disk formats are handled, exactly as
   BlueWallet / CryptoCrawler produce them:

     1. "Salted__"  — the current BlueWallet format and the legacy CryptoJS
                      one: base64( "Salted__"(8) + salt(8) + AES-256-CBC ),
                      key+IV = OpenSSL EVP_BytesToKey(MD5, 1 iteration).
                      Unauthenticated, so a correct password is recognised by
                      valid PKCS#7 padding + strict UTF-8 + the decrypted text
                      looking like wallet data (BlueWallet's own gate is
                      UTF-8 + length >= 10).

     2. "v2:"       — scrypt (N=32768, r=8, p=1, dkLen=32) + AES-256-GCM:
                      base64 after the prefix = salt(16) + iv(12) + ct+tag.
                      Authenticated, so the GCM tag confirms the password.

   The per-password cost for "v2:" is the pure-JS scrypt, which parallelises
   well across Web Workers. "Salted__" is MD5 + AES-CBC and is fast. A single
   -threaded fallback runs if Workers are unavailable.
   ========================================================================= */

/* ---------- MD5 constants (also injected into the worker) ---------- */
const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const MD5_K = new Int32Array(64);
for (let ki = 0; ki < 64; ki++) MD5_K[ki] = Math.floor(Math.abs(Math.sin(ki + 1)) * 4294967296) | 0;

/* ---------- helpers ---------- */
function utf8(s) { return new TextEncoder().encode(String(s)); }

function b64ToBytes(str) {
    let c = String(str).replace(/\s+/g, '');
    while (c.length % 4) c += '=';
    const bin = atob(c);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function concatBytes() {
    let n = 0;
    for (let i = 0; i < arguments.length; i++) n += arguments[i].length;
    const out = new Uint8Array(n);
    let p = 0;
    for (let i = 0; i < arguments.length; i++) { out.set(arguments[i], p); p += arguments[i].length; }
    return out;
}

/* ---------- MD5 + OpenSSL EVP_BytesToKey (CryptoJS / "Salted__") ---------- */
function md5(data) {
    const n = data.length, total = ((n + 8) >> 6) + 1, m = new Uint8Array(total * 64);
    m.set(data);
    m[n] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(total * 64 - 8, (n << 3) >>> 0, true);
    dv.setUint32(total * 64 - 4, Math.floor(n / 536870912), true);
    let a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;
    for (let o = 0; o < total * 64; o += 64) {
        let a = a0, b = b0, c = c0, d = d0;
        for (let i = 0; i < 64; i++) {
            let f, g; const r = i >> 4;
            if (r === 0) { f = (b & c) | (~b & d); g = i; }
            else if (r === 1) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
            else if (r === 2) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
            else { f = c ^ (b | ~d); g = (7 * i) & 15; }
            const x = (f + a + MD5_K[i] + dv.getInt32(o + g * 4, true)) | 0, s = MD5_S[r * 4 + (i & 3)];
            a = d; d = c; c = b;
            b = (b + ((x << s) | (x >>> (32 - s)))) | 0;
        }
        a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
    }
    const out = new Uint8Array(16), ov = new DataView(out.buffer);
    ov.setInt32(0, a0, true); ov.setInt32(4, b0, true); ov.setInt32(8, c0, true); ov.setInt32(12, d0, true);
    return out;
}

function evpBytesToKey(pw, salt, len) {
    let out = new Uint8Array(0), prev = new Uint8Array(0);
    while (out.length < len) { prev = md5(concatBytes(prev, pw, salt)); out = concatBytes(out, prev); }
    return out.subarray(0, len);
}

/* ---------- scrypt (for the "v2:" format) ---------- */
function dfcReadUInt32LE(a, o) { return ((a[o]) | (a[o + 1] << 8) | (a[o + 2] << 16) | (a[o + 3] << 24)); }
function dfcBlockxor(S, Si, D, Di, len) { for (let i = 0; i < len; i++) D[Di + i] ^= S[Si + i]; }
function dfcRotl(a, b) { return (a << b) | (a >>> (32 - b)); }

function dfcSalsa20_8(B, B32, x) {
    let i;
    for (i = 0; i < 16; i++) {
        B32[i] = (B[i * 4 + 0] & 0xff) << 0;
        B32[i] |= (B[i * 4 + 1] & 0xff) << 8;
        B32[i] |= (B[i * 4 + 2] & 0xff) << 16;
        B32[i] |= (B[i * 4 + 3] & 0xff) << 24;
    }
    for (i = 0; i < 16; i++) x[i] = B32[i];
    for (i = 8; i > 0; i -= 2) {
        x[4] ^= dfcRotl(x[0] + x[12], 7); x[8] ^= dfcRotl(x[4] + x[0], 9);
        x[12] ^= dfcRotl(x[8] + x[4], 13); x[0] ^= dfcRotl(x[12] + x[8], 18);
        x[9] ^= dfcRotl(x[5] + x[1], 7); x[13] ^= dfcRotl(x[9] + x[5], 9);
        x[1] ^= dfcRotl(x[13] + x[9], 13); x[5] ^= dfcRotl(x[1] + x[13], 18);
        x[14] ^= dfcRotl(x[10] + x[6], 7); x[2] ^= dfcRotl(x[14] + x[10], 9);
        x[6] ^= dfcRotl(x[2] + x[14], 13); x[10] ^= dfcRotl(x[6] + x[2], 18);
        x[3] ^= dfcRotl(x[15] + x[11], 7); x[7] ^= dfcRotl(x[3] + x[15], 9);
        x[11] ^= dfcRotl(x[7] + x[3], 13); x[15] ^= dfcRotl(x[11] + x[7], 18);
        x[1] ^= dfcRotl(x[0] + x[3], 7); x[2] ^= dfcRotl(x[1] + x[0], 9);
        x[3] ^= dfcRotl(x[2] + x[1], 13); x[0] ^= dfcRotl(x[3] + x[2], 18);
        x[6] ^= dfcRotl(x[5] + x[4], 7); x[7] ^= dfcRotl(x[6] + x[5], 9);
        x[4] ^= dfcRotl(x[7] + x[6], 13); x[5] ^= dfcRotl(x[4] + x[7], 18);
        x[11] ^= dfcRotl(x[10] + x[9], 7); x[8] ^= dfcRotl(x[11] + x[10], 9);
        x[9] ^= dfcRotl(x[8] + x[11], 13); x[10] ^= dfcRotl(x[9] + x[8], 18);
        x[12] ^= dfcRotl(x[15] + x[14], 7); x[13] ^= dfcRotl(x[12] + x[15], 9);
        x[14] ^= dfcRotl(x[13] + x[12], 13); x[15] ^= dfcRotl(x[14] + x[13], 18);
    }
    for (i = 0; i < 16; ++i) B32[i] = x[i] + B32[i];
    for (i = 0; i < 16; i++) {
        const bi = i * 4;
        B[bi + 0] = (B32[i] >> 0 & 0xff);
        B[bi + 1] = (B32[i] >> 8 & 0xff);
        B[bi + 2] = (B32[i] >> 16 & 0xff);
        B[bi + 3] = (B32[i] >> 24 & 0xff);
    }
}

function dfcBlockmix(BY, Bi, Yi, r, _X, B32, x) {
    let i;
    _X.set(BY.subarray(Bi + (2 * r - 1) * 64, Bi + (2 * r - 1) * 64 + 64), 0);
    for (i = 0; i < 2 * r; i++) {
        dfcBlockxor(BY, i * 64, _X, 0, 64);
        dfcSalsa20_8(_X, B32, x);
        BY.set(_X.subarray(0, 64), Yi + (i * 64));
    }
    for (i = 0; i < r; i++) BY.set(BY.subarray(Yi + (i * 2) * 64, Yi + (i * 2) * 64 + 64), Bi + (i * 64));
    for (i = 0; i < r; i++) BY.set(BY.subarray(Yi + (i * 2 + 1) * 64, Yi + (i * 2 + 1) * 64 + 64), Bi + (i + r) * 64);
}

function dfcSmix(B, Bi, r, N, V, XY, _X, B32, x) {
    const Xi = 0, Yi = 128 * r;
    XY.set(B.subarray(Bi, Bi + Yi), Xi);
    for (let i = 0; i < N; i++) {
        V.set(XY.subarray(Xi, Xi + Yi), i * Yi);
        dfcBlockmix(XY, Xi, Yi, r, _X, B32, x);
    }
    for (let i = 0; i < N; i++) {
        const offset = Xi + (2 * r - 1) * 64;
        const j = dfcReadUInt32LE(XY, offset) & (N - 1);
        dfcBlockxor(V, j * Yi, XY, Xi, Yi);
        dfcBlockmix(XY, Xi, Yi, r, _X, B32, x);
    }
    B.set(XY.subarray(Xi, Xi + Yi), Bi);
}

async function dfcPbkdf2(passwordBytes, saltBytes, iterations, dkLenBytes) {
    const key = await self.crypto.subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveBits']);
    const bits = await self.crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations }, key, dkLenBytes * 8);
    return new Uint8Array(bits);
}

function dfcMakeScratch(N, r) {
    return {
        XY: new Uint8Array(256 * r),
        V: new Uint8Array(128 * r * N),
        B32: new Int32Array(16),
        x: new Int32Array(16),
        _X: new Uint8Array(64),
    };
}

async function scrypt(passwordBytes, saltBytes, N, r, p, dkLen, scratch) {
    const s = scratch || dfcMakeScratch(N, r);
    const B = await dfcPbkdf2(passwordBytes, saltBytes, 1, p * 128 * r);
    for (let i = 0; i < p; i++) dfcSmix(B, i * 128 * r, r, N, s.V, s.XY, s._X, s.B32, s.x);
    return dfcPbkdf2(passwordBytes, B, 1, dkLen);
}

/* ---------- BlueWallet decryption ---------- */

// "Salted__" (AES-256-CBC, EVP_BytesToKey MD5). Returns plaintext bytes, or
// null for a wrong password (WebCrypto throws on bad PKCS#7 padding).
async function saltedDecrypt(b64text, password) {
    let raw;
    try { raw = b64ToBytes(b64text); } catch (e) { return null; }
    if (raw.length < 32 || (raw.length - 16) % 16 !== 0) return null;
    // "Salted__"
    if (raw[0] !== 0x53 || raw[1] !== 0x61 || raw[2] !== 0x6c || raw[3] !== 0x74 ||
        raw[4] !== 0x65 || raw[5] !== 0x64 || raw[6] !== 0x5f || raw[7] !== 0x5f) return null;
    const kv = evpBytesToKey(utf8(password), raw.subarray(8, 16), 48);
    try {
        const key = await self.crypto.subtle.importKey('raw', kv.subarray(0, 32), { name: 'AES-CBC' }, false, ['decrypt']);
        const pt = await self.crypto.subtle.decrypt({ name: 'AES-CBC', iv: kv.subarray(32, 48) }, key, raw.subarray(16));
        return new Uint8Array(pt);
    } catch (e) { return null; }
}

// "v2:" (scrypt + AES-256-GCM). Returns plaintext bytes, or null for a wrong
// password (the GCM tag fails to verify).
async function v2Decrypt(text, password, scratch) {
    let raw;
    try { raw = b64ToBytes(text.slice(3)); } catch (e) { return null; }
    if (raw.length < 45) return null;
    const kb = await scrypt(utf8(password), raw.subarray(0, 16), 32768, 8, 1, 32, scratch);
    try {
        const key = await self.crypto.subtle.importKey('raw', kb, { name: 'AES-GCM' }, false, ['decrypt']);
        const pt = await self.crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(16, 28) }, key, raw.subarray(28));
        return new Uint8Array(pt);
    } catch (e) { return null; }
}

// BlueWallet's own success gate: strict UTF-8 and length >= 10.
function decodePlain(bytes) {
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch (e) { return null; }
    if (text.length < 10) return null;
    return text;
}

// Extra guard for the unauthenticated "Salted__" format: the decrypted text
// should be valid JSON or overwhelmingly printable, otherwise it is a
// coincidental padding match, not the real password.
function looksLikePlaintext(text) {
    const t = text.trim();
    if (t.charAt(0) === '{' || t.charAt(0) === '[') {
        try { JSON.parse(t); return true; } catch (e) { /* fall through */ }
    }
    const chars = Array.from(text);
    let printable = 0;
    for (const ch of chars) {
        const c = ch.codePointAt(0);
        if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126) || c >= 160) printable++;
    }
    return chars.length > 0 && printable / chars.length >= 0.85;
}

// Try one password against a single bucket. Returns the match or null.
async function tryBucket(bk, index, password, scratch) {
    let pt;
    if (bk.kind === 'v2') pt = await v2Decrypt(bk.text, password, scratch);
    else pt = await saltedDecrypt(bk.text, password);
    if (!pt) return null;
    const text = decodePlain(pt);
    if (text === null) return null;
    if (bk.kind === 'salted' && !looksLikePlaintext(text)) return null;
    return { bucketIndex: index, kind: bk.kind, text };
}

// Try one password against every bucket. Returns the first match or null.
async function tryPassword(buckets, password, scratch) {
    for (let b = 0; b < buckets.length; b++) {
        const hit = await tryBucket(buckets[b], b, password, scratch);
        if (hit) return hit;
    }
    return null;
}

// Try one password against every bucket NOT already solved. Returns every
// match (a password can open more than one bucket), so a whole run can recover
// a real + decoy (plausible-deniability) set in one pass.
async function tryPasswordAll(buckets, password, scratch, solved) {
    const hits = [];
    for (let b = 0; b < buckets.length; b++) {
        if (solved && solved[b]) continue;
        const hit = await tryBucket(buckets[b], b, password, scratch);
        if (hit) hits.push(hit);
    }
    return hits;
}

/* =========================================================================
   Parallel sweep across Web Workers — built inline from the crypto functions
   above (via Function.prototype.toString), so they need no separate file and
   work both in the Electron app and when opened directly from file://. A
   single-threaded fallback runs if Workers are unavailable.
   ========================================================================= */

const WORKER_CONSTS =
    'const MD5_S = ' + JSON.stringify(MD5_S) + ';\n' +
    'const MD5_K = Int32Array.from(' + JSON.stringify(Array.from(MD5_K)) + ');\n';

const WORKER_FNS = [
    utf8, b64ToBytes, concatBytes, md5, evpBytesToKey,
    dfcReadUInt32LE, dfcBlockxor, dfcRotl, dfcSalsa20_8, dfcBlockmix, dfcSmix, dfcPbkdf2, dfcMakeScratch, scrypt,
    saltedDecrypt, v2Decrypt, decodePlain, looksLikePlaintext, tryBucket, tryPassword, tryPasswordAll,
];

const WORKER_BOOTSTRAP = `
let __stop = false;
const __solved = Object.create(null);     // bucket indices already opened (anywhere)
let __solvedCount = 0;
let __totalBuckets = 0;
function __markSolved(idx) { if (!__solved[idx]) { __solved[idx] = 1; __solvedCount++; } }
self.onmessage = async function (e) {
    const m = e.data || {};
    if (m.type === 'stop') { __stop = true; return; }
    if (m.type === 'solved') { __markSolved(m.bucketIndex); return; }
    if (m.type === 'ping') {
        try { await self.crypto.subtle.digest('SHA-256', new Uint8Array([0])); self.postMessage({ type: 'pong' }); }
        catch (err) { self.postMessage({ type: 'error', message: 'crypto.subtle unavailable in worker' }); }
        return;
    }
    if (m.type !== 'start') return;
    __stop = false;
    try {
        const buckets = m.buckets, passwords = m.passwords, base = m.base;
        __totalBuckets = buckets.length;
        const hasV2 = buckets.some(function (b) { return b.kind === 'v2'; });
        const scratch = hasV2 ? dfcMakeScratch(32768, 8) : null;
        let since = 0;
        for (let i = 0; i < passwords.length; i++) {
            if (__stop || __solvedCount >= __totalBuckets) break;
            let hits = [];
            try { hits = await tryPasswordAll(buckets, passwords[i], scratch, __solved); } catch (_) { hits = []; }
            since++;
            if (hits.length) {
                self.postMessage({ type: 'progress', delta: since });
                since = 0;
                for (let h = 0; h < hits.length; h++) {
                    __markSolved(hits[h].bucketIndex);
                    self.postMessage({ type: 'found', index: base + i, password: passwords[i], hit: hits[h] });
                }
                if (__solvedCount >= __totalBuckets) break;
            }
            if (since >= 8) {
                self.postMessage({ type: 'progress', delta: since });
                since = 0;
                await new Promise(function (r) { setTimeout(r, 0); }); // let 'stop'/'solved' arrive
                if (__stop) break;
            }
        }
        if (since) self.postMessage({ type: 'progress', delta: since });
        self.postMessage({ type: 'done' });
    } catch (err) {
        self.postMessage({ type: 'error', message: String(err && err.message ? err.message : err) });
    }
};
`;

let _workerUrl = null;
function getWorkerUrl() {
    if (_workerUrl) return _workerUrl;
    const src = WORKER_CONSTS + '\n' + WORKER_FNS.map(fn => fn.toString()).join('\n\n') + '\n\n' + WORKER_BOOTSTRAP;
    _workerUrl = URL.createObjectURL(new Blob([src], { type: 'application/javascript' }));
    return _workerUrl;
}

let _workersUsable = null;
async function workersUsable() {
    if (_workersUsable !== null) return _workersUsable;
    if (typeof Worker === 'undefined') { _workersUsable = false; return false; }
    let w = null;
    try { w = new Worker(getWorkerUrl()); } catch (e) { _workersUsable = false; return false; }
    const ok = await new Promise((resolve) => {
        const to = setTimeout(() => resolve(false), 3000);
        w.onmessage = (e) => {
            if (e.data && e.data.type === 'pong') { clearTimeout(to); resolve(true); }
            else if (e.data && e.data.type === 'error') { clearTimeout(to); resolve(false); }
        };
        w.onerror = () => { clearTimeout(to); resolve(false); };
        try { w.postMessage({ type: 'ping' }); } catch (e) { clearTimeout(to); resolve(false); }
    });
    try { w.terminate(); } catch (e) { /* ignore */ }
    _workersUsable = ok;
    return ok;
}

let activeWorkers = [];

// Split the password list across workers; keep going until every bucket is
// opened or the whole list is exhausted, collecting one match per bucket.
function runWithWorkers(buckets, passwords, nThreads, onProgress, onFound) {
    return new Promise((resolve) => {
        const total = passwords.length;
        const threads = Math.max(1, Math.min(nThreads, total));
        const chunk = Math.ceil(total / threads);
        const workers = [];
        let finished = 0;
        let settled = false;
        const results = [];
        const solved = Object.create(null);

        const cleanup = () => {
            workers.forEach(w => { try { w.terminate(); } catch (e) { /* ignore */ } });
            activeWorkers = [];
        };
        const finish = () => {
            if (settled) return;
            settled = true; cleanup();
            resolve({ found: results.length > 0, results, stopped: stopRequested });
        };

        for (let t = 0; t < threads; t++) {
            const base = t * chunk;
            const slice = passwords.slice(base, base + chunk);
            if (slice.length === 0) continue;
            const w = new Worker(getWorkerUrl());
            workers.push(w);
            w.onmessage = (e) => {
                const msg = e.data || {};
                if (settled) return;
                if (msg.type === 'progress') {
                    onProgress(msg.delta);
                } else if (msg.type === 'found') {
                    const b = msg.hit.bucketIndex;
                    if (solved[b]) return;                 // first finder wins
                    solved[b] = 1;
                    const rec = { index: msg.index, password: msg.password, hit: msg.hit };
                    results.push(rec);
                    if (onFound) onFound(rec);
                    // Tell every worker to stop wasting effort on this bucket.
                    workers.forEach(x => { try { x.postMessage({ type: 'solved', bucketIndex: b }); } catch (e2) { /* ignore */ } });
                    if (results.length >= buckets.length) finish();   // all buckets opened
                } else if (msg.type === 'done') {
                    finished++;
                    if (finished >= workers.length) finish();
                } else if (msg.type === 'error') {
                    settled = true; cleanup(); resolve({ found: results.length > 0, results, error: msg.message });
                }
            };
            w.onerror = (err) => {
                if (settled) return;
                settled = true; cleanup();
                resolve({ found: results.length > 0, results, error: (err && err.message) || 'worker error' });
            };
            w.postMessage({ type: 'start', buckets, passwords: slice, base });
        }

        activeWorkers = workers;
        if (workers.length === 0) resolve({ found: false, results: [] });
    });
}

// Single-threaded fallback (Workers unavailable). Same collect-all behaviour.
async function runSingleThread(buckets, passwords, onProgress, onFound) {
    const hasV2 = buckets.some(b => b.kind === 'v2');
    const scratch = hasV2 ? dfcMakeScratch(32768, 8) : null;
    const results = [];
    const solved = Object.create(null);
    let since = 0;
    for (let i = 0; i < passwords.length; i++) {
        if (stopRequested) { if (since) onProgress(since); return { found: results.length > 0, results, stopped: true }; }
        if (results.length >= buckets.length) break;
        let hits = [];
        try { hits = await tryPasswordAll(buckets, passwords[i], scratch, solved); } catch (_) { hits = []; }
        since++;
        for (const hit of hits) {
            solved[hit.bucketIndex] = 1;
            const rec = { index: i, password: passwords[i], hit };
            results.push(rec);
            if (onFound) onFound(rec);
        }
        if (since >= 4) { onProgress(since); since = 0; await yieldToUI(); }
    }
    if (since) onProgress(since);
    return { found: results.length > 0, results };
}

/* =========================================================================
   Wallet-blob parsing
   ========================================================================= */

// Pull every encrypted bucket out of whatever the user pasted: a raw blob, a
// JSON array of blobs, an AsyncStorage dump — anything containing the tokens.
function extractBuckets(input) {
    const buckets = [];
    const seen = Object.create(null);
    const add = (tok, kind) => {
        if (seen[tok]) return;
        seen[tok] = 1;
        buckets.push({ kind, text: tok });
    };
    const text = String(input || '');
    // One combined scan so buckets keep the order they appear in the input.
    const re = /(v2:[A-Za-z0-9+/]{60,}={0,2})|(U2FsdGVkX1[A-Za-z0-9+/]{20,}={0,2})/g;
    let m;
    while ((m = re.exec(text))) {
        if (m[1]) add(m[1], 'v2'); else add(m[2], 'salted');
    }
    return buckets;
}

// Collect wallet secrets (seed phrases / keys) from the decrypted JSON.
function collectSecrets(text) {
    const out = [];
    const seen = Object.create(null);
    let data;
    try { data = JSON.parse(text.trim()); } catch (e) { return out; }

    const pushWallet = (w) => {
        if (!w || typeof w !== 'object') return;
        const secret = typeof w.secret === 'string' ? w.secret.trim() : '';
        if (!secret || seen[secret]) return;
        seen[secret] = 1;
        out.push({
            label: (typeof w.label === 'string' && w.label.trim()) || '(unnamed wallet)',
            type: typeof w.type === 'string' ? w.type : '',
            value: secret,
        });
    };

    const walletsOf = (d) => {
        if (Array.isArray(d)) return d;
        if (d && Array.isArray(d.wallets)) return d.wallets;
        return null;
    };

    const list = walletsOf(data);
    if (list) list.forEach(pushWallet);

    // Fallback: deep scan for any "secret" string field.
    if (!out.length) {
        const stack = [data];
        let guard = 0;
        while (stack.length && guard++ < 20000) {
            const node = stack.pop();
            if (!node || typeof node !== 'object') continue;
            if (typeof node.secret === 'string') pushWallet(node);
            for (const k in node) { const v = node[k]; if (v && typeof v === 'object') stack.push(v); }
        }
    }
    return out;
}

/* =========================================================================
   UI
   ========================================================================= */

const $ = id => document.getElementById(id);

const walletBtn = $('wallet-btn');
const walletInput = $('wallet-input');
const walletName = $('wallet-name');
const walletText = $('wallet-text');
const pwBtn = $('pw-btn');
const pwInput = $('pw-input');
const pwName = $('pw-name');
const pwCount = $('pw-count');
const pwList = $('pw-list');
const runBtn = $('run-btn');
const stopBtn = $('stop-btn');
const progressWrap = $('progress-wrap');
const progressBar = $('progress-bar');
const progressStatus = $('progress-status');
const resultPanel = $('result-panel');
const resultTitle = $('result-title');
const resultBody = $('result-body');
const output = $('output');
const clearBtn = $('clear-btn');
const toast = $('toast');

let walletBuckets = [];
let running = false;
let stopRequested = false;

/* MessageChannel-based yield: allows a repaint between passwords. */
const _mc = new MessageChannel();
let _yieldResolve = null;
_mc.port1.onmessage = () => { if (_yieldResolve) { const r = _yieldResolve; _yieldResolve = null; r(); } };
function yieldToUI() {
    return new Promise(resolve => { _yieldResolve = resolve; _mc.port2.postMessage(0); });
}

/* ---------- output log ---------- */
function log(text, cls) {
    const span = document.createElement('span');
    if (cls) span.className = cls;
    span.textContent = text + '\n';
    output.appendChild(span);
    output.scrollTop = output.scrollHeight;
}

function clearOutput() { output.textContent = ''; }

function showToast(text) {
    toast.textContent = text;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2200);
}

/* ---------- password counter ---------- */
function parsePasswords() {
    return pwList.value.split('\n').map(p => p.replace(/\r$/, '')).filter(p => p.length > 0);
}

function updatePwCount() {
    const n = parsePasswords().length;
    pwCount.textContent = n > 0 ? `${n} passwords` : '';
}

pwList.addEventListener('input', updatePwCount);

/* ---------- wallet input ---------- */
function setWalletName(text, state, title) {
    walletName.textContent = text;
    walletName.classList.remove('set', 'valid', 'invalid');
    if (state) walletName.classList.add(state);
    if (title) walletName.title = title; else walletName.removeAttribute('title');
}

function refreshBuckets(sourceLabel) {
    walletBuckets = extractBuckets(walletText.value);
    if (!walletBuckets.length) {
        if (walletText.value.trim()) {
            setWalletName(sourceLabel || 'No BlueWallet blob found', 'invalid',
                'No "U2FsdGVkX1…" or "v2:…" encrypted blob was found in the input.');
        } else {
            setWalletName('No file selected', null);
        }
        return;
    }
    const nV2 = walletBuckets.filter(b => b.kind === 'v2').length;
    const nSalted = walletBuckets.length - nV2;
    const parts = [];
    if (nSalted) parts.push(`${nSalted} Salted__ (AES-256-CBC)`);
    if (nV2) parts.push(`${nV2} v2 (scrypt+AES-GCM)`);
    const n = walletBuckets.length;
    setWalletName(
        `${(sourceLabel ? sourceLabel + ' — ' : '')}${n} bucket${n > 1 ? 's' : ''}: ${parts.join(', ')}`,
        'valid',
        'Encrypted BlueWallet buckets detected.');
}

walletBtn.addEventListener('click', () => walletInput.click());

walletInput.addEventListener('change', async () => {
    const file = walletInput.files[0];
    if (!file) return;
    try {
        const text = await file.text();
        walletText.value = text;
        refreshBuckets(`${file.name} (${file.size} byte)`);
    } catch (e) {
        setWalletName('Could not read the file', null);
    }
});

walletText.addEventListener('input', () => refreshBuckets(null));

pwBtn.addEventListener('click', () => pwInput.click());

pwInput.addEventListener('change', async () => {
    const file = pwInput.files[0];
    if (!file) return;
    try {
        pwList.value = await file.text();
        pwName.textContent = file.name;
        pwName.classList.add('set');
        updatePwCount();
    } catch (e) {
        pwName.textContent = 'Could not read the file';
        pwName.classList.remove('set');
    }
});

/* ---------- run ---------- */
function setRunning(state) {
    running = state;
    runBtn.classList.toggle('display-none', state);
    stopBtn.classList.toggle('display-none', !state);
    walletBtn.disabled = state;
    pwBtn.disabled = state;
    pwList.disabled = state;
    walletText.disabled = state;
}

function showResult(success, titleText, fields) {
    resultPanel.classList.remove('display-none', 'success', 'fail');
    resultPanel.classList.add(success ? 'success' : 'fail');
    resultTitle.textContent = titleText;
    resultBody.innerHTML = '';
    (fields || []).forEach(f => {
        const field = document.createElement('div');
        field.className = 'result-field';
        const label = document.createElement('div');
        label.className = 'result-label';
        label.textContent = f.label;
        const valueRow = document.createElement('div');
        valueRow.className = 'result-value';
        const code = document.createElement('code');
        code.textContent = f.value;
        valueRow.appendChild(code);
        if (f.copy !== false) {
            const btn = document.createElement('button');
            btn.className = 'copy-btn';
            btn.textContent = 'Copy';
            btn.addEventListener('click', () => {
                navigator.clipboard.writeText(f.value);
                showToast(f.label + ' copied');
            });
            valueRow.appendChild(btn);
        }
        field.appendChild(label);
        field.appendChild(valueRow);
        resultBody.appendChild(field);
    });
}

runBtn.addEventListener('click', run);
stopBtn.addEventListener('click', () => {
    stopRequested = true;
    progressStatus.textContent = 'Stopping…';
    activeWorkers.forEach(w => { try { w.postMessage({ type: 'stop' }); } catch (e) { /* ignore */ } });
});

function fmtDuration(sec) {
    if (!isFinite(sec) || sec < 0) return '?';
    sec = Math.round(sec);
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return (h ? h + 'h ' : '') + (h || m ? m + 'm ' : '') + s + 's';
}

async function run() {
    if (running) return;

    if (!walletBuckets.length) { showToast('Paste or choose a BlueWallet blob first'); return; }
    const passwords = parsePasswords();
    if (passwords.length === 0) { showToast('Add at least one password'); return; }

    stopRequested = false;
    setRunning(true);
    resultPanel.classList.add('display-none');
    progressWrap.classList.remove('display-none');
    progressBar.style.width = '0%';
    clearOutput();

    const total = passwords.length;
    const hasV2 = walletBuckets.some(b => b.kind === 'v2');
    const useWorkers = await workersUsable();
    // scrypt (v2) needs ~32 MiB of scratch per thread — cap threads so a big
    // machine doesn't try to allocate gigabytes.
    const hw = navigator.hardwareConcurrency || 4;
    const cap = hasV2 ? 8 : 16;
    const nThreads = useWorkers ? Math.max(1, Math.min(hw, cap, total)) : 1;

    const nV2 = walletBuckets.filter(b => b.kind === 'v2').length;
    const nSalted = walletBuckets.length - nV2;
    log(`Buckets: ${nSalted} Salted__ (AES-256-CBC), ${nV2} v2 (scrypt N=32768 + AES-256-GCM)`, 'log-muted');
    log(`Testing ${total} passwords…`, 'log-muted');
    log(useWorkers ? `workers: ${nThreads} threads` : 'workers: unavailable — running single-threaded', 'log-muted');

    let done = 0;
    const t0 = performance.now();
    const onProgress = (delta) => { done += delta; };
    const onFound = (rec) => {
        const fmt = rec.hit.kind === 'v2' ? 'v2 (scrypt+AES-GCM)' : 'Salted__ (AES-CBC)';
        log(`\n✓ bucket #${rec.hit.bucketIndex + 1} unlocked by password #${rec.index + 1}: ${rec.password}  [${fmt}]`, 'log-hit');
    };

    const timer = setInterval(() => {
        const elapsed = (performance.now() - t0) / 1000;
        const rate = done / Math.max(elapsed, 0.001);
        const eta = rate > 0 ? (total - done) / rate : Infinity;
        const pct = Math.min(100, (done / total) * 100).toFixed(1);
        progressBar.style.width = pct + '%';
        progressStatus.textContent = `${done}/${total} (${pct}%)  ${Math.round(rate)}/s  elapsed ${fmtDuration(elapsed)}  ETA ${fmtDuration(eta)}`;
    }, 300);

    let result;
    try {
        result = useWorkers
            ? await runWithWorkers(walletBuckets, passwords, nThreads, onProgress, onFound)
            : await runSingleThread(walletBuckets, passwords, onProgress, onFound);
    } catch (e) {
        result = { found: false, results: [], error: (e && e.message) || String(e) };
    }

    clearInterval(timer);
    const secs = ((performance.now() - t0) / 1000).toFixed(1);
    const nb = walletBuckets.length;
    const results = (result.results || []).slice().sort((a, b) => a.hit.bucketIndex - b.hit.bucketIndex);

    if (result.error) {
        progressBar.style.width = results.length ? '100%' : '0%';
        progressStatus.textContent = 'Error';
        log('\nError during run: ' + result.error, 'log-err');
    }

    if (results.length) {
        progressBar.style.width = '100%';
        if (!result.error) {
            const base = (result.stopped || stopRequested) ? 'Stopped' : 'Done';
            progressStatus.textContent = results.length >= nb
                ? `Done — all ${nb} bucket${nb > 1 ? 's' : ''} unlocked (${secs}s)`
                : `${base} — unlocked ${results.length} of ${nb} buckets (${secs}s)`;
        }
        presentResults(results, nb);
    } else if (result.stopped || stopRequested) {
        progressStatus.textContent = `Stopped (${secs}s)`;
        log('\nStopped by the user.', 'log-err');
    } else if (!result.error) {
        progressBar.style.width = '100%';
        progressStatus.textContent = `Done — no matching password (${secs}s)`;
        log(`\n✗ None of the ${total} passwords matched any of the ${nb} bucket${nb > 1 ? 's' : ''}.`, 'log-err');
        showResult(false, '✗ No matching password', [
            { label: 'Result', value: `Tested ${total} passwords against ${nb} bucket${nb > 1 ? 's' : ''} with no match. Check the list or add more.`, copy: false },
        ]);
    }

    setRunning(false);
}

function presentResults(results, totalBuckets) {
    const unlocked = results.length;
    const fields = [{
        label: 'Summary',
        value: `Unlocked ${unlocked} of ${totalBuckets} bucket${totalBuckets > 1 ? 's' : ''}.`,
        copy: false,
    }];

    results.forEach((rec) => {
        const hit = rec.hit;
        const b = hit.bucketIndex + 1;
        const fmtLabel = hit.kind === 'v2' ? 'v2 (scrypt + AES-256-GCM, authenticated)' : 'Salted__ (AES-256-CBC)';
        fields.push({ label: `Bucket #${b} — password`, value: rec.password });
        fields.push({ label: `Bucket #${b} — format`, value: fmtLabel, copy: false });
        const secrets = collectSecrets(hit.text);
        if (secrets.length) {
            secrets.forEach((s, i) => {
                const words = s.value.trim().split(/\s+/).length;
                const suffix = s.type ? ` [${s.type}]` : '';
                const label = secrets.length > 1
                    ? `Bucket #${b} — seed/secret ${i + 1} (${s.label})${suffix}`
                    : `Bucket #${b} — seed/secret (${s.label})${suffix}`;
                fields.push({ label, value: s.value });
                log(`${s.label}${suffix} (${words} word${words > 1 ? 's' : ''}): ${s.value}`, 'log-ok');
            });
        } else {
            fields.push({
                label: `Bucket #${b} — info`,
                value: 'Decrypted, but no wallet "secret" field was found — see the full content in the log.',
                copy: false,
            });
        }
    });

    const title = unlocked >= totalBuckets
        ? `✓ BlueWallet unlocked — all ${totalBuckets} bucket${totalBuckets > 1 ? 's' : ''}`
        : `✓ BlueWallet — ${unlocked} of ${totalBuckets} bucket${totalBuckets > 1 ? 's' : ''} unlocked`;
    showResult(true, title, fields);

    // Full decrypted content per bucket in the log (selectable/copyable text).
    results.forEach((rec) => {
        const b = rec.hit.bucketIndex + 1;
        log(`\n— Bucket #${b} decrypted content —`, 'log-muted');
        let pretty = rec.hit.text;
        try { pretty = JSON.stringify(JSON.parse(rec.hit.text.trim()), null, 2); } catch (e) { /* not JSON */ }
        log(pretty);
    });
}

clearBtn.addEventListener('click', () => {
    clearOutput();
    output.textContent = 'Waiting to run…';
    progressWrap.classList.add('display-none');
    resultPanel.classList.add('display-none');
});

/* ---------- theme sync with CryptoToolbox ---------- */
window.addEventListener('message', function (event) {
    if (event.source !== window.parent) return;
    var data = event.data;
    if (data && data.source === 'cryptotoolbox' && data.type === 'theme' &&
        (data.theme === 'light' || data.theme === 'dark')) {
        document.documentElement.setAttribute('data-theme', data.theme);
        try { localStorage.setItem('theme', data.theme); } catch (e) { /* ignored */ }
    }
});
