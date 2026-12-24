// cage.cjs: runs ONE test file of a tar archive without any file system: the archive comes in on descriptor FD, stays in memory, and what a test writes stays there too
const fs = require("node:fs"), path = require("node:path"), mod = require("node:module"), { fileURLToPath, pathToFileURL } = require("node:url");
const ROOT = "/hub", FD = Number(process.env.CAGE_FD ?? 3), t0 = Date.now(), real = { readSync: fs.readSync, fstatSync: fs.fstatSync, writeSync: fs.writeSync };
const files = new Map(), dirs = new Map([["/", new Set()]]);
const addDir = (d) => { if (dirs.has(d)) return; dirs.set(d, new Set()); const p = path.dirname(d); addDir(p); dirs.get(p).add(path.basename(d)); };
const put = (p, b) => { addDir(path.dirname(p)); dirs.get(path.dirname(p)).add(path.basename(p)); files.set(p, b); };
{ const parts = []; for (;;) { const b = Buffer.allocUnsafe(1 << 20), n = real.readSync(FD, b, 0, b.length, null); if (!n) break; parts.push(b.subarray(0, n)); }
  const all = Buffer.concat(parts), str = (o, n) => { const s = all.subarray(o, o + n), z = s.indexOf(0); return s.subarray(0, z < 0 ? n : z).toString(); }; let long = null;
  for (let o = 0; o + 512 <= all.length && all[o];) { const size = parseInt(str(o + 124, 12).trim() || "0", 8), type = String.fromCharCode(all[o + 156]), pre = str(o + 345, 155), name = long ?? (pre ? pre + "/" : "") + str(o, 100), body = all.subarray(o + 512, o + 512 + size); long = null;
    if (type === "x") { const m = /\d+ path=([^\n]*)\n/.exec(body.toString()); if (m) long = m[1]; } else if (type === "0" || type === "\0") put(path.join(ROOT, name), body); else if (type === "5") addDir(path.join(ROOT, name).replace(/\/$/, "")); o += 512 + Math.ceil(size / 512) * 512; } }
addDir("/tmp"); process.env.TMPDIR = "/tmp"; process.env.HOME = "/tmp"; let cwd = ROOT; process.cwd = () => cwd; process.chdir = (d) => { cwd = path.resolve(cwd, d); };
const at = (p) => path.resolve(cwd, p instanceof URL ? fileURLToPath(p) : Buffer.isBuffer(p) ? p.toString() : String(p)).replace(/(.)\/$/, "$1");
const no = (code, call, p) => Object.assign(new Error(`${code}: ${code === "ENOENT" ? "no such file or directory" : code}, ${call} '${p}'`), { code, syscall: call, path: p, errno: -2 });
const stat = (p, call = "stat") => { const f = files.get(p), d = dirs.has(p); if (!f && !d) throw no("ENOENT", call, p); const t = new Date(t0); return { size: f?.length ?? 4096, mode: f ? 0o100644 : 0o40755, mtimeMs: t0, ctimeMs: t0, atimeMs: t0, birthtimeMs: t0, mtime: t, ctime: t, atime: t, birthtime: t, ino: 1, dev: 1, nlink: 1, uid: 0, gid: 0, isFile: () => Boolean(f), isDirectory: () => !f, isSymbolicLink: () => false, isFIFO: () => false, isSocket: () => false, isBlockDevice: () => false, isCharacterDevice: () => false }; };
const enc = (o) => (typeof o === "string" ? o : o?.encoding);
const S = {
  readFileSync(p, o) { if (typeof p === "number") { const b = Buffer.from(open.get(p)?.b ?? files.get(open.get(p)?.p) ?? ""); return enc(o) ? b.toString(enc(o)) : b; } const a = at(p), b = files.get(a); if (!b) throw no(dirs.has(a) ? "EISDIR" : "ENOENT", "open", a); return enc(o) ? b.toString(enc(o)) : Buffer.from(b); },
  writeFileSync(p, d, o) { const a = typeof p === "number" ? open.get(p).p : at(p); if (!dirs.has(path.dirname(a))) throw no("ENOENT", "open", a); if (o?.flag === "wx" && files.has(a)) throw no("EEXIST", "open", a); put(a, typeof d === "string" ? Buffer.from(d, enc(o) ?? "utf8") : Buffer.from(d)); },
  appendFileSync(p, d) { const a = at(p); put(a, Buffer.concat([files.get(a) ?? Buffer.alloc(0), Buffer.from(d)])); },
  existsSync(p) { try { const a = at(p); return files.has(a) || dirs.has(a); } catch { return false; } },
  statSync(p, o) { try { return stat(at(p)); } catch (e) { if (o?.throwIfNoEntry === false) return undefined; throw e; } },
  accessSync(p) { stat(at(p), "access"); },
  readdirSync(p, o) { const a = at(p); if (!dirs.has(a)) throw no("ENOENT", "scandir", a); const out = [], go = (d, pre) => { for (const n of [...dirs.get(d)].sort()) { const f = path.join(d, n), isD = dirs.has(f); out.push(o?.withFileTypes ? Object.assign(Object.create(fs.Dirent.prototype), { name: n, parentPath: d, path: d, isFile: () => !isD, isDirectory: () => isD, isSymbolicLink: () => false }) : pre + n); if (o?.recursive && isD) go(f, pre + n + "/"); } }; go(a, ""); return out; },
  mkdirSync(p, o) { const a = at(p); if (dirs.has(a)) { if (!o?.recursive) throw no("EEXIST", "mkdir", a); return undefined; } if (!o?.recursive && !dirs.has(path.dirname(a))) throw no("ENOENT", "mkdir", a); addDir(a); return a; },
  mkdtempSync(p) { const a = at(p) + Math.random().toString(36).slice(2, 8).padEnd(6, "0"); addDir(a); return a; },
  rmSync(p, o) { const a = at(p); if (!files.has(a) && !dirs.has(a)) { if (o?.force) return; throw no("ENOENT", "rm", a); } for (const m of [files, dirs]) for (const k of [...m.keys()]) if (k === a || k.startsWith(a + "/")) m.delete(k); dirs.get(path.dirname(a))?.delete(path.basename(a)); },
  renameSync(a, b) { a = at(a); b = at(b); if (!files.has(a) && !dirs.has(a)) throw no("ENOENT", "rename", a); for (const [k, v] of [...files]) if (k === a || k.startsWith(a + "/")) put(b + k.slice(a.length), v); S.rmSync(a, { recursive: true }); },
  copyFileSync(a, b) { put(at(b), S.readFileSync(a)); }, chmodSync() {}, utimesSync() {}, realpathSync(p) { const a = at(p); stat(a); return a; },
  openSync(p, f = "r") { const a = at(p); if (/^r/.test(f)) stat(a, "open"); else if (!files.has(a) || /^w/.test(f)) put(a, Buffer.alloc(0)); open.set(++last, { p: a, at: 0 }); return last; }, closeSync(n) { open.delete(n); },
  readSync(n, b, off = 0, len = b.length, pos = null) { const h = open.get(n); if (!h) return real.readSync(n, b, off, len, pos); if (off && typeof off === "object") ({ offset: off = 0, length: len = b.length, position: pos = null } = off); const s = pos ?? h.at, k = files.get(h.p).copy(b, off, s, s + len); if (pos === null) h.at += k; return k; },
  writeSync(n, d, ...r) { const h = open.get(n); if (!h) return real.writeSync(n, d, ...r); const b = Buffer.from(d); files.set(h.p, Buffer.concat([files.get(h.p), b])); return b.length; }, fsyncSync() {}, fstatSync(n) { const h = open.get(n); return h ? stat(h.p) : real.fstatSync(n); },
}; const open = new Map(); let last = 1000;
S.unlinkSync = S.rmSync; S.rmdirSync = S.rmSync; S.lstatSync = S.statSync; S.realpathSync.native = S.realpathSync; Object.assign(fs, S);
for (const k of Object.keys(S)) { const n = k.slice(0, -4); if (typeof fs[n] === "function" && n !== "exists") fs[n] = (...a) => { const cb = a.pop(); let r, e = null; try { r = S[k](...a); } catch (x) { e = x; } process.nextTick(cb, e, r); }; if (typeof fs.promises[n] === "function") fs.promises[n] = async (...a) => S[k](...a); }
fs.createReadStream = (p, o) => require("node:stream").Readable.from([S.readFileSync(p, o)]);
mod.syncBuiltinESMExports();
const isMod = (p) => files.has(p);
mod.registerHooks({
  resolve(s, c, next) { if (/^(node:|data:)/.test(s) || mod.isBuiltin(s)) return next(s, c); if (/^(\.{0,2}\/|file:)/.test(s)) { const u = new URL(s, c.parentURL?.startsWith("file:") ? c.parentURL : pathToFileURL(cwd + "/")), p = fileURLToPath(u); if (isMod(p)) return { url: u.href, format: p.endsWith(".json") ? "json" : p.endsWith(".cjs") ? "commonjs" : "module", shortCircuit: true }; throw Object.assign(new Error(`Cannot find module '${p}' imported from ${c.parentURL}`), { code: "ERR_MODULE_NOT_FOUND" }); } throw Object.assign(new Error(`Cannot find package '${s}' imported from ${c.parentURL}`), { code: "ERR_MODULE_NOT_FOUND" }); },
  load(u, c, next) { if (!u.startsWith("file:")) return next(u, c); const p = fileURLToPath(u); if (!isMod(p)) return next(u, c); return { format: c.format ?? "module", source: files.get(p), shortCircuit: true }; } });
const one = process.argv[1]; process.argv.length = 1; process.argv[1] = path.join(ROOT, one); delete process.env.CAGE_FD;
import(pathToFileURL(path.join(ROOT, one)).href).catch((e) => { console.error(e); process.exitCode = 1; });
