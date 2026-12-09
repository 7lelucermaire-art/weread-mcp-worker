// Single-owner OAuth consent handler. Never put the owner secret in a URL.
const esc = s => String(s).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
async function matches(a,b) {
  const enc = new TextEncoder();
  const x = await crypto.subtle.digest("SHA-256",enc.encode(a));
  const y = await crypto.subtle.digest("SHA-256",enc.encode(b));
  return crypto.subtle.timingSafeEqual(x,y);
}
export async function authorize(request,env) {
  const headers = {"Cache-Control":"no-store","Content-Type":"text/plain; charset=utf-8","X-Content-Type-Options":"nosniff"};
  const fail = (message,status=400) => new Response(message,{status,headers});
  if (!env.MCP_AUTH_TOKEN || !env.OAUTH_KV) return fail("Authorization unavailable",503);
  const oauth = env.OAUTH_PROVIDER;
  try {
    if (request.method === "GET") {
      const auth = await oauth.parseAuthRequest(request);
      const details = await oauth.describeConsent(auth);
      const consent = await oauth.beginConsent(auth);
      consent.headers.set("Content-Type","text/html; charset=utf-8");
      consent.headers.set("Cache-Control","no-store");
      consent.headers.set("Referrer-Policy","no-referrer");
      consent.headers.set("Content-Security-Policy","default-src 'none'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'");
      return new Response(`<!doctype html><html lang="zh"><meta charset="utf-8"><title>微信读书授权</title><h1>微信读书授权</h1><p>应用：${esc(details.clientName)}（${esc(details.clientDomain || "名称未经验证")}）</p><p>授权返回地址：${esc(details.redirectHost)}</p><p>权限：读取私人阅读记录、管理共读批注。仅在你主动发起连接且确认返回地址可信时授权。</p><p>请求范围：${esc(details.scope.join(", "))}</p><form method="post" action="/authorize"><input type="hidden" name="handle" value="${esc(consent.handle)}"><label>个人访问口令 <input type="password" name="password" autocomplete="current-password"></label><button name="decision" value="approve">授权</button><button name="decision" value="deny">拒绝</button></form></html>`,{headers:consent.headers});
    }
    if (request.method !== "POST") return fail("Method not allowed",405);
    // The provider binds the consent handle to the initiating browser and validates it on approval/denial.
    const form = await request.formData();
    const handle = String(form.get("handle") || "");
    if (form.get("decision") !== "approve") {
      const denied = await oauth.denyConsent(request,handle);
      return new Response(null,{status:302,headers:denied.headers});
    }
    if (!await matches(String(form.get("password") || ""),env.MCP_AUTH_TOKEN)) return fail("口令错误，请重新发起授权",403);
    const approved = await oauth.approveConsent(request,handle);
    const {redirectTo} = await oauth.completeAuthorization({request:approved.request,userId:"owner",metadata:{},scope:approved.request.scope,props:{userId:"owner"}});
    approved.headers.set("Location",redirectTo);
    approved.headers.set("Cache-Control","no-store");
    return new Response(null,{status:302,headers:approved.headers});
  } catch {
    return fail("授权请求无效或已过期，请重新发起连接");
  }
}
