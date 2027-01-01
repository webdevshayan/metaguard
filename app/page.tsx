export default function Home() {
  return (
    <main className="mx-auto max-w-2xl px-6 py-20">
      <h1 className="text-4xl font-semibold tracking-tight">MetaGuard</h1>
      <p className="mt-4 text-lg text-zinc-400">
        Tell AI bots from humans on your site. One API call returns a verdict,
        a confidence score, and a verifiable receipt your SDK can check
        offline. Free 10k verifications/day; then $0.001 each.
      </p>
      <pre className="mt-6 overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-900 p-4 text-sm">
        <code>{`curl -X POST https://<host>/verify \\
  -H 'authorization: Bearer mg_…' \\
  -H 'content-type: application/json' \\
  -d '{"behavioral":{"pointerMoves":14,"dwellMs":2100}}'`}</code>
      </pre>
      <p className="mt-3 text-sm text-zinc-500">
        SDKs: <code>@metaguard/middleware</code> (Node/Next, in-repo) and a
        Laravel middleware (in-repo). Heuristics are intentionally not
        documented publicly.
      </p>
      <a href="/dashboard" className="mt-10 inline-block rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500">
        Dashboard
      </a>
    </main>
  );
}
