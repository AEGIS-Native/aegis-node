// Reference check of a pack result bundle, v1. No dependency. Returns "ok" or the first refusal: SIGNATURE, SHAPE, PACK, END, CPU.
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
const sha = (t) => createHash("sha256").update(t, "utf8").digest("hex");
const HASH = /^[0-9a-f]{64}$/, int = (n) => Number.isSafeInteger(n) && n >= 0;
const only = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
const BODY = ["schema", "pack_sha256", "program_sha256", "program_manifest_sha256", "engine", "engine_version", "build_manifest_sha256", "end", "cpu_us", "units"];
const ENDS = ["COMPLETE", "OWNER_ACTIVE", "STOPPED", "TIME_UP", "UNIT_FAILURES", "NODE_ERROR"], REASONS = ["fuel", "trap", "output", "input", "start"];
const unitOk = (u) => {
  if (u === null || typeof u !== "object" || !HASH.test(u.unit_sha256) || !(u.seed === null || HASH.test(u.seed))) return false;
  const base = ["unit_sha256", "seed", "status"], ran = () => int(u.fuel) && int(u.resumes) && u.resumes <= 64;
  if (u.status === "not_started" || u.status === "interrupted") return only(u, base);
  if (u.status === "done") return only(u, [...base, "output", "fuel", "resumes"]) && ran() && typeof u.output === "string" && u.output.isWellFormed() && Buffer.byteLength(u.output) <= 1024;
  return u.status === "failed" && only(u, [...base, "reason", "fuel", "resumes"]) && ran() && REASONS.includes(u.reason);
};
// JSON.parse keeps the last of two equal keys and hides the first. Re-counting the keys of the text catches that: count every string that is followed by a colon outside strings.
const keysIn = (text) => (text.match(/"(?:[^"\\]|\\.)*"\s*:?/gs) ?? []).filter((s) => s.endsWith(":")).length;
const keysOf = (v) => v === null || typeof v !== "object" ? 0 : Array.isArray(v) ? v.reduce((n, x) => n + keysOf(x), 0) : Object.values(v).reduce((n, x) => n + 1 + keysOf(x), 0);
/** `ctx` comes from the Hub's own records: origin, owner_id, agent_id, issue_id, lease_id, node_id, key_generation, public_key_b64, now_ms, max_age_ms. */
export function checkBundle(bundle, packText, ctx) {
  const p = bundle?.proof;
  if (!only(bundle, ["body", "proof"]) || typeof bundle.body !== "string" || Buffer.byteLength(bundle.body) > 4 * 1024 * 1024 || !only(p, ["node_id", "key_generation", "issued_at_ms", "signature_b64"])) return "SHAPE";
  if (p.node_id !== ctx.node_id || p.key_generation !== ctx.key_generation || !int(p.issued_at_ms) || Math.abs(ctx.now_ms - p.issued_at_ms) > ctx.max_age_ms || typeof p.signature_b64 !== "string") return "SIGNATURE";
  const line = JSON.stringify(["aegis-node-pack-result/v1", ctx.origin, ctx.owner_id, ctx.agent_id, ctx.issue_id, ctx.lease_id, ctx.node_id, ctx.key_generation, sha(bundle.body), p.issued_at_ms]);
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(ctx.public_key_b64, "base64").toString("base64url") }, format: "jwk" });
  const sig = Buffer.from(p.signature_b64, "base64");
  if (sig.length !== 64 || sig.toString("base64") !== p.signature_b64 || !edVerify(null, Buffer.from(line), key, sig)) return "SIGNATURE";
  let b; try { b = JSON.parse(bundle.body); } catch { return "SHAPE"; }
  if (!only(b, BODY) || b.schema !== "aegis.node.pack_result/v1" || ![b.pack_sha256, b.program_sha256, b.program_manifest_sha256, b.build_manifest_sha256].every((x) => HASH.test(x)) || ![b.engine, b.engine_version].every((x) => typeof x === "string" && x && x.length <= 64) || !ENDS.includes(b.end) || !int(b.cpu_us) || !Array.isArray(b.units) || !b.units.every(unitOk) || keysIn(bundle.body) !== keysOf(b)) return "SHAPE";
  const pack = JSON.parse(packText);
  if (b.pack_sha256 !== sha(packText) || b.program_sha256 !== pack.program_sha256 || b.program_manifest_sha256 !== pack.program_manifest_sha256 || b.units.length !== pack.units.length || !b.units.every((u, i) => u.unit_sha256 === pack.units[i].unit_sha256 && u.seed === pack.units[i].seed)) return "PACK";
  // units run in order: ran (done or failed), then at most one interrupted, then not_started
  const ran = b.units.findIndex((u) => u.status === "interrupted" || u.status === "not_started"), n = ran < 0 ? b.units.length : ran;
  if (b.units.some((u, i) => i > n && u.status !== "not_started")) return "END";
  if ((n === b.units.length) !== (b.end === "COMPLETE")) return "END";
  if (b.end === "UNIT_FAILURES" && (b.units[n].status === "interrupted" || n < 3 || ![1, 2, 3].every((k) => b.units[n - k].status === "failed"))) return "END";
  return b.cpu_us > pack.cpu_us_reserved ? "CPU" : "ok";
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const { readFileSync } = await import("node:fs"); const f = JSON.parse(readFileSync(process.argv[2] ?? new URL("data/pack_vectors.json", import.meta.url), "utf8")); let bad = 0;
  for (const v of f.vectors) { const got = checkBundle(v.bundle, f.pack_text, f.context); if (got !== v.expect) { bad++; console.log("BAD", v.name, "expected", v.expect, "got", got); } }
  console.log(`${f.vectors.length} vectors, ${bad} wrong`); process.exit(bad ? 1 : 0);
}
