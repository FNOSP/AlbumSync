"use strict";
/* 荣耀云相册平台 UI 模块（T57.6 最小化图片验证码登录）。
 *
 * 仅认证闭环：账密登录 → 后端返回 captcha_required + base64 图 → 展示 +
 * 输入框 + 「换一张」→ 提交（auth/2fa 复用，后端按平台分发）。
 * 状态机：
 *   ok               登录成功
 *   captcha_required 首次取码（image 必有）
 *   captcha_retry    验证码错误（可重试，image 可能为空=沿用旧图）
 *   error            终态错误（凭据错/极验引导/过期）
 */
PlatformUI.register("honor", {
  label: "荣耀云相册",
  userIdLabel: "荣耀用户 ID",
  wizardDesc: "图片验证码登录（2023-11-23 后上市设备）",
  albumTip() { return "荣耀平台当前为认证先行版，图库同步即将支持"; },

  wizardCredHtml() {
    return `
      <label>荣耀账号（手机号）
        <input id="w-honor-user" placeholder="手机号" autocomplete="off"></label>
      <label>密码
        <input id="w-honor-pass" type="password" placeholder="荣耀账号密码"></label>`;
  },
  collectWizardCred() {
    return {
      username: ($("w-honor-user") || {}).value || "",
      password: ($("w-honor-pass") || {}).value || "",
    };
  },
  wizardFinishHint() {
    return "向导完成后，进入「认证与安全」点击「账密登录」，按提示输入图片验证码。";
  },

  authSummaryRows(a) {
    const rows = [];
    if (a && a.pending_2fa && a.pending_2fa.flow === "honor_captcha") {
      rows.push(["登录流程", '<span class="badge warn">等待验证码输入</span>']);
    }
    rows.push(["登录方式", "账号密码 + 图片验证码"]);
    return rows;
  },

  renderAuthMethods(accountId) {
    if (this._mountedFor === accountId) return;
    this._mountedFor = accountId;
    const mount = $("auth-methods-mount");
    mount.innerHTML = `
      <div class="card" style="margin-top:12px">
        <h3>账密登录（图片验证码）</h3>
        <div class="tip" id="honor-login-tip" style="display:block"></div>
        <div id="honor-captcha-area" style="display:none;margin-top:10px">
          <img id="honor-captcha-img" alt="图形验证码"
               style="height:44px;border:1px solid var(--border);border-radius:6px;cursor:pointer"
               title="点击换一张" onclick="honorRefreshCaptcha()">
          <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-top:8px">
            <label>图片验证码
              <input id="honor-captcha-code" placeholder="输入图中字符" autocomplete="off"
                     style="width:130px" maxlength="6"></label>
            <button class="btn" style="align-self:end" onclick="honorSubmitCaptcha()">提交登录</button>
          </div>
        </div>
        <div style="margin-top:10px">
          <button class="btn primary" id="btn-honor-login" onclick="honorStartLogin()">账密登录</button>
        </div>
      </div>`;
    $("honor-login-tip").textContent =
      "登录过程需要输入图片验证码。若多次失败或提示极验滑块，请在浏览器完成一次登录后使用 cURL 导入（即将支持）。";
  },

  onAuthRefresh(a) {
    if (a && a.pending_2fa && a.pending_2fa.flow === "honor_captcha") {
      const area = $("honor-captcha-area");
      if (area && area.style.display === "none") {
        // 有挂起会话但图未展示（页面刷新场景）：发起一次刷新取图
        honorRefreshCaptcha(true);
      }
    }
  },

  renderSettingsCred(mount, accountId) {
    if (this._credFor === accountId) return;
    this._credFor = accountId;
    const acct = this._lastAcct || {};
    mount.innerHTML = `
      <span class="k">荣耀账号</span><span>${esc(acct.username || "—")}</span>
      <span class="k">登录方式</span><span>图片验证码（认证与安全页操作）</span>`;
  },

  onConfigLoaded(c) {
    // c = 当前账号对象（loadConfig 传入 accounts/<id> 的 account）
    if (c && c.platform === "honor" && c.username && $("w-honor-user")) {
      $("w-honor-user").value = c.username;
    }
    this._lastAcct = c || null;
  },

  credentialPayload() { return null; },

  applyCurlCopy() { /* cURL 导入 Phase 1 未启用（能力声明 False，卡片隐藏） */ },
});

/* ---------- 荣耀登录交互（模块内自治，不外泄平台名） ---------- */

async function honorStartLogin() {
  const id = curId(); if (!id) return;
  const btn = $("btn-honor-login"); btn.disabled = true;
  try {
    const r = await api(`accounts/${id}/auth/login`, { method: "POST", body: {} });
    honorHandleLoginResult(r);
  } catch (e) {
    $("honor-login-tip").textContent = "登录失败：" + e.message;
  } finally { btn.disabled = false; }
}

async function honorRefreshCaptcha(silent) {
  const id = curId(); if (!id) return;
  try {
    const r = await api(`accounts/${id}/auth/captcha/refresh`, { method: "POST", body: {} });
    if (r.status === "ok" && r.image) {
      $("honor-captcha-img").src = r.image;
      $("honor-captcha-area").style.display = "";
    } else if (!silent) {
      toast(r.message || "刷新验证码失败", "err");
    }
  } catch (e) {
    if (!silent) toast("刷新验证码失败：" + e.message, "err");
  }
}

async function honorSubmitCaptcha() {
  const id = curId(); if (!id) return;
  const code = ($("honor-captcha-code").value || "").trim();
  if (!code) { toast("请输入图片验证码", "err"); return; }
  try {
    const r = await api(`accounts/${id}/auth/2fa`, { method: "POST", body: { code } });
    honorHandleLoginResult(r);
  } catch (e) {
    $("honor-login-tip").textContent = "提交失败：" + e.message;
  }
}

function honorHandleLoginResult(r) {
  if (r.status === "captcha_required" || r.status === "captcha_retry") {
    if (r.image) $("honor-captcha-img").src = r.image;
    $("honor-captcha-area").style.display = "";
    $("honor-captcha-code").value = "";
    $("honor-captcha-code").focus();
    $("honor-login-tip").textContent = r.message || "请输入图片验证码";
    if (r.status === "captcha_retry") toast(r.message || "验证码错误，请重试", "err");
    return;
  }
  $("honor-captcha-area").style.display = "none";
  if (r.status === "ok") {
    $("honor-login-tip").textContent = r.message || "登录成功";
    toast(r.message || "登录成功", "ok");
    refreshAuth();
  } else {
    $("honor-login-tip").textContent = r.message || "登录失败";
    toast(r.message || "登录失败", "err");
  }
}
