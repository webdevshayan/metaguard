/**
 * @metaguard/middleware — Node/Next middleware helper.
 *
 * import { metaguard } from "@metaguard/middleware";
 * export default metaguard({ apiKey: process.env.METAGUARD_API_KEY, endpoint: "https://keyrotato…" });
 *
 * NOTE (publish): the package is vendored in-repo under packages/ until an
 * npm publish token is provisioned; publish with `cd packages/middleware-js
 * && npm publish`.
 */
import { createHmac } from "node:crypto";

export interface VerifyResponse {
  verdict: "human" | "bot" | "unknown";
  confidence: number;
  receipt_id: string;
  receipt: string;
}

export interface MetaguardOptions {
  apiKey: string;
  endpoint?: string; // default https://metaguard.vercel.app/verify
  /** Block or observe. observe = attach x-metaguard-verdict and pass. */
  mode?: "block" | "observe";
  /** Verdicts that get blocked (default: ["bot"] at confidence ≥ 0.8). */
  blockVerdicts?: string[];
  minConfidence?: number;
  fetchImpl?: typeof fetch;
}

export async function verify(req: Request, opts: MetaguardOptions): Promise<VerifyResponse | null> {
  const endpoint = opts.endpoint ?? "https://metaguard.vercel.app/verify";
  const headers: Record<string, string> = {
    authorization: `Bearer ${opts.apiKey}`,
    "content-type": "application/json",
    "user-agent": req.headers.get("user-agent") ?? "",
  };
  for (const h of ["sec-fetch-site", "sec-fetch-mode", "accept-language"]) {
    const v = req.headers.get(h);
    if (v) headers[h] = v;
  }
  const body = JSON.stringify({
    intervalMs: undefined,
    tlsFingerprintHash: req.headers.get("x-mg-tls-hash") ?? undefined,
  });
  try {
    const fetchImpl = opts.fetchImpl ?? fetch;
    const res = await fetchImpl(endpoint, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    return (await res.json()) as VerifyResponse;
  } catch {
    return null; // fail open: MetaGuard being down must not take sites down
  }
}

/** Next.js middleware factory (mode default: observe; block on bot+confidence). */
export function metaguard(opts: MetaguardOptions) {
  return async function middleware(req: Request): Promise<Response | undefined> {
    const v = await verify(req, opts);
    if (!v) return undefined;
    const blockVerdicts = opts.blockVerdicts ?? ["bot"];
    const min = opts.minConfidence ?? 0.8;
    const shouldBlock = opts.mode !== "observe" && blockVerdicts.includes(v.verdict) && v.confidence >= min;
    if (shouldBlock) {
      return new Response("Blocked by MetaGuard", { status: 403, headers: { "x-metaguard-receipt": v.receipt_id } });
    }
    const res = new Response(undefined); // pass-through marker for framework adapters
    res.headers.set("x-metaguard-verdict", v.verdict);
    res.headers.set("x-metaguard-receipt", v.receipt_id);
    return res;
  };
}

/** Offline receipt verification with the site's signing secret. */
export function verifyReceiptOffline(token: string, signingSecret: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = createHmac("sha256", signingSecret).update(`${header}.${body}`).digest("base64url");
  if (sig.length !== expected.length) return null;
  let ok = true;
  for (let i = 0; i < expected.length; i++) if (sig[i] !== expected[i]) ok = false;
  if (!ok) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (typeof payload.exp !== "number" || payload.exp * 1000 < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}
