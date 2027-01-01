"use client";

import { useCallback, useEffect, useState } from "react";

interface Site {
  id: string;
  name: string;
  apiKeyPrefix: string;
  revoked: boolean;
  verificationsToday: number;
  quotaResetAt: string;
}

export default function Dashboard() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [sites, setSites] = useState<Site[]>([]);
  const [name, setName] = useState("");
  const [message, setMessage] = useState("");
  const [secret, setSecret] = useState<{ api_key: string; signing_secret: string } | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [selected, setSelected] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/sites", { cache: "no-store" });
    if (res.status === 401) {
      setAuthed(false);
      return;
    }
    setSites((await res.json()).sites ?? []);
    setAuthed(true);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const loadDetail = useCallback(async (id: string) => {
    setSelected(id);
    const res = await fetch(`/api/sites/${id}`, { cache: "no-store" });
    if (res.ok) setDetail(await res.json());
  }, []);

  async function auth(e: React.FormEvent) {
    e.preventDefault();
    setMessage("");
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (res.ok) load();
    else setMessage((await res.json().catch(() => ({}))).error ?? `failed (${res.status})`);
  }

  async function signup(e: React.FormEvent) {
    e.preventDefault();
    setMessage("");
    const res = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (res.ok) load();
    else setMessage((await res.json().catch(() => ({}))).error ?? `failed (${res.status})`);
  }

  async function addSite(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/sites", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      setSecret({ api_key: data.api_key, signing_secret: data.signing_secret });
      setName("");
      load();
    } else setMessage(data.error ?? `failed (${res.status})`);
  }

  async function revoke(id: string) {
    await fetch("/api/sites", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ site_id: id, revoked: true }),
    });
    load();
  }

  async function remove(id: string) {
    await fetch(`/api/sites?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    if (selected === id) setSelected(null);
    load();
  }

  if (authed === null) return <main className="mx-auto max-w-3xl px-6 py-20 text-zinc-400">loading…</main>;

  if (!authed) {
    return (
      <main className="mx-auto max-w-md px-6 py-20">
        <h1 className="text-2xl font-semibold">MetaGuard dashboard</h1>
        <form onSubmit={auth} className="mt-6 space-y-3">
          <input type="email" placeholder="email" value={email} onChange={(e) => setEmail(e.target.value)} required className="w-full rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2" />
          <input type="password" placeholder="password" value={password} onChange={(e) => setPassword(e.target.value)} required className="w-full rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2" />
          <button className="w-full rounded-lg bg-indigo-600 px-4 py-2 font-medium text-white hover:bg-indigo-500">Sign in</button>
        </form>
        <form onSubmit={signup} className="mt-3">
          <button className="w-full rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-300">Create account</button>
        </form>
        {message && <p className="mt-3 text-sm text-red-400">{message}</p>}
      </main>
    );
  }

  return (
    <main className="mx-auto max-w-3xl px-6 py-12">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Sites</h1>
        <button onClick={async () => { await fetch("/api/auth/login", { method: "DELETE" }); setAuthed(false); }} className="rounded-lg border border-zinc-700 px-3 py-1.5 text-sm text-zinc-400">Sign out</button>
      </div>

      {secret && (
        <div className="mt-4 rounded-xl border border-amber-700 bg-amber-950/40 p-4 text-sm">
          <div className="font-medium text-amber-300">Store these now — shown once:</div>
          <div className="mt-2 break-all">API key: <code>{secret.api_key}</code></div>
          <div className="mt-1 break-all">Signing secret: <code>{secret.signing_secret}</code></div>
          <button onClick={() => setSecret(null)} className="mt-2 text-xs text-zinc-400 underline">dismissed</button>
        </div>
      )}

      <form onSubmit={addSite} className="mt-6 flex gap-2">
        <input placeholder="site name" value={name} onChange={(e) => setName(e.target.value)} required className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2" />
        <button className="rounded-lg bg-indigo-600 px-4 py-2 font-medium text-white hover:bg-indigo-500">Add site</button>
      </form>

      <div className="mt-8 space-y-3">
        {sites.map((s) => (
          <div key={s.id} className={`rounded-xl border p-4 ${selected === s.id ? "border-indigo-700" : "border-zinc-800"}`}>
            <div className="flex items-start justify-between gap-3">
              <button onClick={() => loadDetail(s.id)} className="text-left">
                <div className="font-medium">{s.name} {s.revoked && <span className="text-red-400 text-xs">(revoked)</span>}</div>
                <div className="text-xs text-zinc-500">{s.apiKeyPrefix}… · {s.verificationsToday} verifications today · resets {new Date(s.quotaResetAt).toLocaleDateString()}</div>
              </button>
              <div className="flex flex-col gap-1 text-xs">
                <button onClick={() => revoke(s.id)} className="rounded border border-zinc-700 px-2 py-1">revoke key</button>
                <button onClick={() => remove(s.id)} className="rounded border border-red-900 px-2 py-1 text-red-400">delete</button>
              </div>
            </div>
          </div>
        ))}
        {sites.length === 0 && <p className="text-zinc-500">no sites yet</p>}
      </div>

      {detail && (
        <div className="mt-10">
          <h2 className="text-lg font-medium">{detail.site.name} — traffic</h2>
          <div className="mt-3 grid grid-cols-4 gap-3 text-sm">
            <div className="rounded-lg border border-zinc-800 p-3"><div className="text-xl">{detail.breakdown.total}</div><div className="text-zinc-500 text-xs">total (recent)</div></div>
            <div className="rounded-lg border border-zinc-800 p-3"><div className="text-xl text-emerald-400">{detail.breakdown.human}</div><div className="text-zinc-500 text-xs">human</div></div>
            <div className="rounded-lg border border-zinc-800 p-3"><div className="text-xl text-red-400">{detail.breakdown.bot}</div><div className="text-zinc-500 text-xs">bot</div></div>
            <div className="rounded-lg border border-zinc-800 p-3"><div className="text-xl text-zinc-400">{detail.breakdown.unknown}</div><div className="text-zinc-500 text-xs">unknown</div></div>
          </div>
          <div className="mt-3 text-xs text-zinc-500">est. false-positive rate: {detail.breakdown.estimatedFalsePositiveRate}</div>
          <h3 className="mt-6 text-sm font-medium text-zinc-300">Recent verifications</h3>
          <div className="mt-2 space-y-1 text-xs text-zinc-400">
            {detail.verifications.slice(0, 10).map((v: any) => (
              <div key={v.receiptId} className="rounded border border-zinc-800 p-2">
                {new Date(v.receivedAt).toLocaleString()} · {v.verdict} ({v.confidence})
              </div>
            ))}
          </div>
          <h3 className="mt-4 text-sm font-medium text-zinc-300">Receipts log</h3>
          <div className="mt-2 text-xs text-zinc-500">{detail.receipts.length} receipts stored</div>
        </div>
      )}
    </main>
  );
}
