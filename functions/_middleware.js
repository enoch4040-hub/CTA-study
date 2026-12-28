const COOKIE_NAME = "cta_auth";
const COOKIE_MAX_AGE = 60 * 60 * 24 * 30; // 30일 유지

function baseHeaders(extra = {}) {
  return {
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    ...extra,
  };
}

async function hmacToken(password, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret || "cta-study-salt-v1"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(password));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getCookie(req, name) {
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return "";
}

function loginPage(errMsg = "") {
  const errHtml = errMsg
    ? `<p style="color:#ff8a80;font-size:13px;margin:0 0 12px;">${errMsg}</p>`
    : "";
  return `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>CTA Study · 입장 비밀번호</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100dvh;display:flex;align-items:center;justify-content:center;
    background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans KR",sans-serif;padding:20px}
  .card{width:100%;max-width:360px;background:#161b22;border:1px solid #30363d;border-radius:16px;padding:28px 24px;text-align:center}
  h1{margin:0 0 6px;font-size:20px}
  p.sub{margin:0 0 20px;font-size:13px;color:#8b949e}
  input[type=password]{width:100%;padding:12px 14px;border-radius:10px;border:1px solid #30363d;background:#0d1117;color:#fff;font-size:15px;margin-bottom:12px}
  button{width:100%;padding:12px;border:0;border-radius:10px;background:#2f81f7;color:#fff;font-size:15px;font-weight:700;cursor:pointer}
  button:hover{background:#388bfd}
</style>
</head>
<body>
  <form class="card" method="POST" action="/__login">
    <h1>🔐 CTA Study</h1>
    <p class="sub">수강생 전용 자료입니다. 비밀번호를 입력하세요.</p>
    ${errHtml}
    <input type="password" name="password" placeholder="입장 비밀번호" autocomplete="current-password" autofocus required>
    <button type="submit">입장하기</button>
  </form>
</body>
</html>`;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const password = (env && env.SITE_PASSWORD ? String(env.SITE_PASSWORD) : "").trim();

  if (url.pathname === "/robots.txt") {
    return new Response("User-agent: *\nDisallow: /\n", {
      headers: { "Content-Type": "text/plain; charset=utf-8", ...baseHeaders() },
    });
  }

  // 비밀번호 미설정 시 안전을 위해 차단 (실수 오픈 방지)
  if (!password) {
    return new Response(
      loginPage("서버에 SITE_PASSWORD 환경변수가 아직 설정되지 않았습니다."),
      { status: 503, headers: { "Content-Type": "text/html; charset=utf-8", ...baseHeaders() } }
    );
  }

  const expected = await hmacToken(password, env.COOKIE_SECRET);

  if (url.pathname === "/__logout") {
    return new Response(null, {
      status: 302,
      headers: baseHeaders({
        Location: "/",
        "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
      }),
    });
  }

  if (url.pathname === "/__login" && request.method === "POST") {
    const form = await request.formData();
    const input = String(form.get("password") || "").trim();
    const got = await hmacToken(input, env.COOKIE_SECRET);
    if (got === expected) {
      return new Response(null, {
        status: 302,
        headers: baseHeaders({
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=${expected}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${COOKIE_MAX_AGE}`,
        }),
      });
    }
    return new Response(loginPage("비밀번호가 맞지 않습니다. 다시 확인해 주세요."), {
      status: 401,
      headers: { "Content-Type": "text/html; charset=utf-8", ...baseHeaders() },
    });
  }

  const cookie = getCookie(request, COOKIE_NAME);
  if (cookie === expected) {
    const res = await next();
    const out = new Response(res.body, res);
    out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
    out.headers.set("Referrer-Policy", "no-referrer");
    return out;
  }

  return new Response(loginPage(), {
    status: 401,
    headers: { "Content-Type": "text/html; charset=utf-8", ...baseHeaders() },
  });
}
