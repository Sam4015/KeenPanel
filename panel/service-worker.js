// Only the generic offline screen lives in this worker. Never store panel responses.
const offline = `<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Нет связи · KeenWEBPANEL</title>
<style>
  body { margin:0; display:grid; min-height:100dvh; place-items:center; background:#f2f6fb; color:#152b45; font:16px/1.5 system-ui,sans-serif }
  main { max-width:22rem; padding:24px; text-align:center }
  b { color:#1476c9 }
  h1 { font-size:1.55rem; margin:.6em 0 }
  a { display:inline-block; padding:12px 24px; margin-top:6px; background:#1269bc; color:white; border-radius:14px; text-decoration:none; font-weight:600 }
  @media (prefers-color-scheme:dark) { body { background:#101b2c; color:#eff6ff } b { color:#93ceff } }
</style></head>
<body><main><b>KeenWEBPANEL</b><h1>Нет связи с панелью</h1>
<p>Проверьте подключение к интернету и попробуйте ещё раз.</p>
<a href="">Повторить</a></main></body></html>`;

self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.mode !== "navigate" ||
      request.destination !== "document" || new URL(request.url).origin !== self.location.origin) return;

  event.respondWith(fetch(request, {cache: "no-store"}).catch(() =>
    new Response(offline, {
      status: 503,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      },
    })
  ));
});
