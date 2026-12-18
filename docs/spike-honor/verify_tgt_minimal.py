#!/usr/bin/env python3
"""T57.8 最小化验证：chkRisk→jsRemoteLogin 序列（无 TGT vs 伪造 CASTGC 对照）."""
import urllib.request, urllib.parse, urllib.error, ssl, http.cookiejar, json, re, random
import html as h

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
ctx = ssl.create_default_context()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def build_session(fake_tgt=None):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirect)
    ru = 'https://cloud.honor.com/home?langCode=zh-cn'
    auth_url = ('https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/authorize?response_type=code'
                '&client_id=221000284&scope=openid%20profile%20https%3A%2F%2Fwww.hihonor.com%2Fauth%2Faccount%2Fmobile.number'
                '&access_type=offline&loginChannel=10000009&reqClientType=10&display=page&lowLogin=true'
                '&lang=zh-cn&redirect_uri=' + urllib.parse.quote(ru, safe=''))
    req = urllib.request.Request(auth_url, headers={'User-Agent': UA})
    with opener.open(req, timeout=30) as r:
        b = r.read().decode('utf-8', 'replace')
    signin = re.search(r"var signin = '([^']+)'", b).group(1)
    req = urllib.request.Request(signin, headers={'User-Agent': UA})
    try:
        with opener.open(req, timeout=30) as r:
            page = r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        req = urllib.request.Request(e.headers.get('Location'), headers={'User-Agent': UA})
        with opener.open(req, timeout=30) as r:
            page = r.read().decode('utf-8', 'replace')
    pt = re.search(r'var pageToken = "([^"]+)"', page).group(1)
    cfg_seg = h.unescape(page[page.find('hnidConfigString'):page.find('hnidConfigString') + 6000])
    ptk = re.search(r'pageTokenKey["\']?\s*:\s*["\']([a-f0-9]+)', cfg_seg).group(1)
    service = urllib.parse.unquote(re.search(r'service=(https[^&"\' ]+)', h.unescape(page)).group(1))
    if fake_tgt:
        import http.cookiejar as _cj
        cj.set_cookie(_cj.Cookie(
            version=0, name='CASTGC', value=fake_tgt,
            port=None, port_specified=False,
            domain='hnid-drcn.cloud.hihonor.com', domain_specified=True, domain_initial_dot=False,
            path='/', path_specified=True, secure=True, expires=None, discard=True,
            comment=None, comment_url=None, rest={}, rfc2109=False,
        ))
    return opener, cj, pt, ptk, service


def post_ajax(opener, svc, form):
    pt = form.get('pageToken', '')
    url = ('https://hnid-drcn.cloud.hihonor.com/CAS/IDM_W/ajaxHandler/'
           + svc + '?reflushCode=' + str(random.random()))
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(url, data=data, headers={
        'User-Agent': UA, 'Content-Type': 'application/x-www-form-urlencoded',
        'Referer': 'https://hnid-drcn.cloud.hihonor.com/CAS/portal/loginAuth.html',
        'X-Requested-With': 'XMLHttpRequest', 'Origin': 'https://hnid-drcn.cloud.hihonor.com',
        'Page-Token': pt,
    })
    with opener.open(req, timeout=30) as r:
        return json.loads(r.read().decode('utf-8', 'replace'))


def main():
    print('=== A. 对照：chkRisk→jsRemoteLogin（无 TGT）===')
    o, cj, pt, ptk, sv = build_session()
    risk = post_ajax(o, 'chkRisk', {
        'pageToken': pt, 'pageTokenKey': ptk,
        'userAccount': '<REDACTED-ACCOUNT>', 'reqClientType': '10', 'operType': '0',
        'lowLogin': 'true', 'service': sv, 'loginChannel': '10000009',
    })
    print('chkRisk:', json.dumps({k: risk.get(k) for k in ('isSuccess', 'siteID', 'isNeedImageCode')}, ensure_ascii=False))
    resp = post_ajax(o, 'jsRemoteLogin', {
        'pageToken': pt, 'pageTokenKey': ptk,
        'loginUrl': 'https://hnid-drcn.cloud.hihonor.com/CAS/portal/login.html',
        'reqClientType': '10', 'loginChannel': '10000009', 'service': sv,
        'lang': 'zh-cn', 'quickAuth': 'true', 'themeName': 'blue', 'countryCode': 'cn',
    })
    print('jsRemoteLogin(无TGT):', json.dumps(resp, ensure_ascii=False)[:200])

    print()
    print('=== B. 实验：chkRisk→jsRemoteLogin（伪造 CASTGC）===')
    o2, cj2, pt2, ptk2, sv2 = build_session('INVALID-TGT-TEST')
    risk2 = post_ajax(o2, 'chkRisk', {
        'pageToken': pt2, 'pageTokenKey': ptk2,
        'userAccount': '<REDACTED-ACCOUNT>', 'reqClientType': '10', 'operType': '0',
        'lowLogin': 'true', 'service': sv2, 'loginChannel': '10000009',
    })
    print('chkRisk:', json.dumps({k: risk2.get(k) for k in ('isSuccess', 'siteID', 'isNeedImageCode')}, ensure_ascii=False))
    resp2 = post_ajax(o2, 'jsRemoteLogin', {
        'pageToken': pt2, 'pageTokenKey': ptk2,
        'loginUrl': 'https://hnid-drcn.cloud.hihonor.com/CAS/portal/login.html',
        'reqClientType': '10', 'loginChannel': '10000009', 'service': sv2,
        'lang': 'zh-cn', 'quickAuth': 'true', 'themeName': 'blue', 'countryCode': 'cn',
    })
    print('jsRemoteLogin(伪造TGT):', json.dumps(resp2, ensure_ascii=False)[:200])

    print()
    print('=== C. 实验补充：chkRisk→jsRemoteLogin（伪造 TGT + jsSiteID + 账密）===')
    # 完整账密提交（伪 TGT 场景）——看验证码判定是否被 TGT 影响
    o3, cj3, pt3, ptk3, sv3 = build_session('INVALID-TGT-TEST')
    risk3 = post_ajax(o3, 'chkRisk', {
        'pageToken': pt3, 'pageTokenKey': ptk3,
        'userAccount': '<REDACTED-ACCOUNT>', 'reqClientType': '10', 'operType': '0',
        'lowLogin': 'true', 'service': sv3, 'loginChannel': '10000009',
    })
    print('chkRisk:', json.dumps({k: risk3.get(k) for k in ('isSuccess', 'siteID', 'isNeedImageCode')}, ensure_ascii=False))
    resp3 = post_ajax(o3, 'jsRemoteLogin', {
        'pageToken': pt3, 'pageTokenKey': ptk3,
        'userAccount': '<REDACTED-ACCOUNT>', 'password': '<REDACTED-PASSWORD>',
        'loginUrl': 'https://hnid-drcn.cloud.hihonor.com/CAS/portal/login.html',
        'reqClientType': '10', 'loginChannel': '10000009', 'service': sv3,
        'lang': 'zh-cn', 'quickAuth': 'true', 'themeName': 'blue', 'countryCode': 'cn',
        'jsSiteID': '1',
        'randomCode': '0000',  # 故意错码：观察错误形态
    })
    print('jsRemoteLogin(账密+错码+伪TGT):', json.dumps(resp3, ensure_ascii=False)[:250])


if __name__ == '__main__':
    main()
