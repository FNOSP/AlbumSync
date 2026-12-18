#!/usr/bin/env python3
"""T57.8b 六小时长效登录验证（urllib 纯代码）

设计要点：
- 种子：.workbuddy-t57/t57_6h_seed.json（真实登录后的 CAS 域 cookie，含 CASTGC）
- 每轮验证「免密续期完整闭环」：authorize → 302 code → POST authorization/login → 心跳
- 每轮之后把服务端可能轮换后的最新 CAS cookie 回写种子（防 CASTGC 轮换导致中途失效
  ——但这也意味着：如果回写后仍然失败，才是真失效）
- 输出：逐轮记录到 t57_6h_log.jsonl，结尾汇总

判定：
- PASS = 连续 6 小时内每轮都免密拿到新门户会话（心跳 200）
- FAIL = 某轮 authorize 不再 302 发 code（TGT 失效信号：200 落 loginAuth.html）
"""
import json
import ssl
import sys
import time
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).parent
SEED = BASE / "t57_6h_seed.json"
LOG = BASE / "t57_6h_log.jsonl"

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

TOTAL_HOURS = 6
INTERVAL_MIN = 30  # 每 30 分钟一轮，共 12 轮（0h/0.5h/.../6h）


def load_seed():
    raw = json.loads(SEED.read_text(encoding="utf-8"))
    jar = http.cookiejar.CookieJar()
    for c in raw:
        jar.set_cookie(http.cookiejar.Cookie(
            version=0, name=c["name"], value=c["value"],
            port=None, port_specified=False,
            domain=c["domain"], domain_specified=True, domain_initial_dot=c["domain"].startswith("."),
            path=c.get("path", "/"), path_specified=True,
            secure=c.get("secure", True), expires=None,
            discard=True, comment=None, comment_url=None,
            rest={"HttpOnly": None} if c.get("httpOnly") else {},
        ))
    return jar


def save_seed(jar):
    """把 jar 里 CAS 域 cookie 回写种子（服务端轮换后保持最新）"""
    keep = []
    for c in jar:
        if "hnid-drcn" in c.domain or c.domain == ".hihonor.com":
            keep.append({
                "name": c.name, "value": c.value, "domain": c.domain,
                "path": c.path, "secure": bool(c.secure), "httpOnly": bool(c.get_nonstandard_attr("HttpOnly", False) if False else False),
            })
    SEED.write_text(json.dumps(keep), encoding="utf-8")
    return len(keep)


def build_opener(jar):
    class NoRed(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), NoRed, urllib.request.HTTPSHandler(context=CTX),
    )
    op.addheaders = [("User-Agent", UA), ("Accept", "*/*"), ("Accept-Language", "zh-CN,zh;q=0.9")]
    return op


def fetch(op, url, data=None, headers=None, method=None):
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"), headers=headers or {})
    try:
        r = op.open(req, timeout=30)
        return r.getcode(), r.geturl(), r.read().decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            return e.code, str(e.url or url), e.read().decode("utf-8", "replace"), dict(e.headers or {})
        except Exception:
            return e.code, str(e.url or url), "", {}


def run_renewal_round():
    """一轮完整免密续期。返回 (ok, detail, jar)"""
    jar = load_seed()
    op = build_opener(jar)

    # ① authorize（CASTGC 在 jar）
    auth_url = ("https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/authorize"
                "?response_type=code&client_id=221000284&scope=openid%20profile%20"
                "https%3A%2F%2Fwww.hihonor.com%2Fauth%2Faccount%2Fmobile.number"
                "&access_type=offline&loginChannel=10000009&reqClientType=10&display=page&lowLogin=true"
                "&lang=zh-cn&redirect_uri=" + urllib.parse.quote("https://cloud.honor.com/home?langCode=zh-cn", safe=""))
    c1, u1, b1, _ = fetch(op, auth_url)
    m = None
    try:
        import re
        m = re.search(r"var signin = '([^']+)'", b1)
    except Exception:
        pass
    if c1 != 200 or not m:
        return False, f"authorize 异常 HTTP {c1}（TGT 失效信号）", jar
    signin = m.group(1)
    if signin.startswith("/"):
        signin = "https://hnid-drcn.cloud.hihonor.com" + signin

    # ② signin → 302 链 → code
    import re
    c2, u2, b2, h2 = fetch(op, signin, headers={"Referer": auth_url})
    nxt = h2.get("Location") or ""
    hop = 1
    code = None
    while hop < 6:
        hop += 1
        if "code=" in nxt:
            code = urllib.parse.unquote(re.search(r"code=([^&]+)", nxt).group(1))
            break
        if not nxt:
            # 200 落 loginAuth = 未发 code（TGT 失效/风控拦截）
            if "loginAuth" in u2:
                return False, f"signin 落 loginAuth.html（TGT 失效） hop={hop}", jar
            return False, f"重定向链断裂 hop={hop} url={u2[:80]}", jar
        c, u, _, hh = fetch(op, nxt)
        nxt = hh.get("Location") or ""
        if "code=" in nxt:
            code = urllib.parse.unquote(re.search(r"code=([^&]+)", nxt).group(1))
            break
        u2 = u
    if not code:
        return False, f"未拿到 code（最终 url={u2[:80]}）", jar

    # ③ POST authorization/login
    login_url = ("https://cloud.honor.com/portal/authorization/login?code=" + urllib.parse.quote(code)
                 + "&redirectUrl=" + urllib.parse.quote("https://cloud.honor.com/home?langCode=zh-cn"))
    payload = json.dumps({"code": code, "redirectUrl": "https://cloud.honor.com/home?langCode=zh-cn"}).encode()
    c3, _, b3, _ = fetch(op, login_url, data=payload, headers={
        "Device-Type": "portal", "Content-Type": "application/json",
        "Origin": "https://cloud.honor.com", "Referer": "https://cloud.honor.com/home?langCode=zh-cn",
    })
    if c3 != 200:
        return False, f"authorization/login HTTP {c3}: {b3[:100]}", jar
    try:
        if json.loads(b3).get("code") != 0:
            return False, f"authorization/login code!=0: {b3[:100]}", jar
    except Exception:
        pass

    # ④ 心跳验证
    csrf = next((c.value for c in jar if c.name == "hc_CSRF_Token"), None)
    if not csrf:
        return False, "门户 cookie 未种（hc_CSRF_Token 缺失）", jar
    c4, _, b4, _ = fetch(op, "https://cloud.honor.com/portal/authorization/heartBeatCheck?langCode=zh-cn",
                         headers={"Csrftoken": csrf, "Device-Type": "portal", "Accept": "application/json"})
    ok = c4 == 200 and '"code":0' in b4
    return ok, f"login=200 心跳={c4} {b4[:60]}（{hop} 跳，code {len(code)} 字符）", jar


def main():
    rounds = TOTAL_HOURS * 60 // INTERVAL_MIN + 1  # 含 0h 首轮
    print(f"[T57.8b 6h 验证] {rounds} 轮 × {INTERVAL_MIN} 分钟，开始于 {datetime.now():%H:%M:%S}")
    results = []
    for i in range(rounds):
        tag = f"R{i:02d} T+{i * INTERVAL_MIN / 60:.1f}h"
        ok, detail, jar = run_renewal_round()
        # 回写种子（CAS 域最新值——服务端可能已轮换 CASTGC/sid）
        saved = save_seed(jar)
        rec = {"t": datetime.now().isoformat(timespec="seconds"), "round": i, "ok": ok, "detail": detail, "seed_cookies": saved}
        results.append(rec)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print(f"  {tag} {'✅' if ok else '❌'} {detail}")
        if not ok:
            print(f"  [FAIL-STOP] {tag} 续期失败——TGT 失效，提前终止")
            break
        if i < rounds - 1:
            time.sleep(INTERVAL_MIN * 60)
    n_ok = sum(1 for r in results if r["ok"])
    print(f"\n[汇总] {n_ok}/{len(results)} 轮通过；" + ("✅ 六小时免密续期长效验证 PASS" if n_ok == rounds else "❌ FAIL"))


if __name__ == "__main__":
    main()
