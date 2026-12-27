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

  /* T65.5：图库探活发现会话 401 → 覆盖顶部绿徽章（health.json 缓存会滞后）。
   * 只在探活已给出 session_expired 时覆盖；不主动发请求（复用 honorSessionState 缓存）。 */
  authBadgeOverride() {
    if (typeof honorSessionState === "string" && honorSessionState === "session_expired") {
      return { ok: false, text: "登录已过期，请导入 cURL", cls: "err" };
    }
    // 缓存为空（用户在同步状态页、没进过认证页）→ 异步探活一次，拿到后重刷徽章。
    // fire-and-forget：不阻塞本次渲染，下次 tick 或探活完成后即显示真实态。
    if (honorSessionState === null && typeof curId === "function" && curId()) {
      honorSessionState = "probing";  // 防止并发重复触发
      honorRefreshGalleryBadge().then(() => {
        if (typeof refreshStatus === "function") refreshStatus();
      });
    }
    return null;
  },

  wizardCredHtml() {
    return `
      <div class="field"><label>荣耀账号（手机号）</label><input id="w-honor-user" placeholder="手机号" autocomplete="off">
        <span class="tip">用于登录态过期后自动重新登录</span></div>
      <div class="field"><label>密码</label><input id="w-honor-pass" type="password" placeholder="荣耀账号密码" autocomplete="current-password">
        <span class="tip">保存于应用私有数据目录，不发往任何第三方</span></div>`;
  },
  collectWizardCred() {
    return {
      username: ($("w-honor-user") || {}).value || "",
      password: ($("w-honor-pass") || {}).value || "",
    };
  },
  wizardFinishHint() {
    return "向导完成后，进入「认证与安全」点击「账密登录」：自动采集设备指纹直登，然后按提示输入短信验证码完成图库授权。";
  },

  authSummaryRows(a) {
    const rows = [];
    if (a && a.pending_2fa && a.pending_2fa.flow === "honor_captcha") {
      rows.push(["登录流程", '<span class="badge warn">等待验证码输入</span>']);
    }
    rows.push(["登录方式", "账号密码 + 设备指纹直登"]);
    return rows;
  },

  renderAuthMethods(accountId) {
    if (this._mountedFor === accountId) {
      // T62.3：重复进入同一账号时仍刷新图库授权徽章/短信输入区
      // （cURL 导入后图库状态由后端 pending 驱动，需每次进入都同步）
      honorRefreshGalleryBadge();
      return;
    }
    this._mountedFor = accountId;
    const mount = $("auth-methods-mount");
    mount.innerHTML = `
      <div class="card" style="margin-top:12px" id="honor-browser-card">
        <h3>登录组件（账密直登依赖） <span id="honor-browser-state" class="badge off">检测中…</span></h3>
        <div class="tip" id="honor-browser-tip" style="display:block"></div>
        <div style="margin-top:8px;display:none;gap:8px" id="honor-browser-actions">
          <button class="btn primary" id="btn-browser-install" onclick="honorInstallBrowser()">安装登录组件（约160MB）</button>
        </div>
        <progress id="honor-browser-progress" style="width:100%;height:8px;display:none;margin-top:8px"></progress>
      </div>
      <div class="card" style="margin-top:12px">
        <h3>账密登录（设备指纹直登）</h3>
        <div class="tip" id="honor-login-tip" style="display:block"></div>
        <div style="margin-top:10px">
          <button class="btn primary" id="btn-honor-login" onclick="honorStartLogin()">账密登录</button>
        </div>
        <div id="honor-gallery-area" style="display:none;margin-top:14px;
             border-top:1px dashed var(--border);padding-top:12px">
          <b style="font-size:13px">图库授权（登录第三步）</b>
          <div class="tip" id="honor-gallery-tip" style="display:block;margin-top:4px"></div>
          <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-top:8px">
            <label>短信验证码
              <input id="honor-gallery-code" placeholder="6 位数字" autocomplete="off"
                     inputmode="numeric" style="width:130px" maxlength="6"></label>
            <button class="btn" style="align-self:end" onclick="honorSubmitGallery()">完成授权</button>
            <button class="btn" id="btn-honor-resend" style="align-self:end" onclick="honorResendGallery()">重发短信</button>
          </div>
        </div>
        <div style="margin-top:10px" id="honor-gallery-badge"></div>
      </div>`;
    $("honor-login-tip").textContent =
      "点击「账密登录」开始：首次将自动安装登录组件（Python 库 + 浏览器，约160MB）并采集设备指纹，之后走直登通道；若触发极验，按提示用浏览器登录后导入 cURL。";
    honorRefreshGalleryBadge();
    honorWatchBrowserStatus();  // T66.7：登录组件状态卡轮询
  },

  onAuthRefresh(a) {
    /* T66.9：图片验证码区块已移除（设备指纹直登不再取图）；
     * 历史挂起会话由后端 web_login 直登成功时清空，此处无需恢复取图。 */
  },

  renderSettingsCred(mount, accountId) {
    if (this._credFor === accountId) return;
    this._credFor = accountId;
    const acct = this._lastAcct || {};
    mount.innerHTML = `
      <div class="card" id="cred-card">
        <h2>账号与认证 <span class="hint">密码以密文保存在 NAS 本地（密钥文件 secret.key，均 chmod 600），提交后不再回显</span></h2>
        <div class="form-grid">
          <div class="field"><label>荣耀账号</label><input type="text" id="f-username" value="${esc(acct.username || "")}" placeholder="手机号">
            <span class="tip">用于设备指纹直登；修改后会触发重新登录</span></div>
          <div class="field"><label>密码</label><input type="password" id="f-password" placeholder="留空保持不变" autocomplete="current-password">
            <span class="tip"><label style="font-weight:400"><input type="checkbox" id="f-password-clear" style="vertical-align:-2px"> 清除已保存的密码</label></span></div>
        </div>
      </div>`;
  },

  onConfigLoaded(c) {
    // c = 当前账号对象（loadConfig 传入 accounts/<id> 的 account）
    if (c && c.platform === "honor" && c.username && $("w-honor-user")) {
      $("w-honor-user").value = c.username;
    }
    this._lastAcct = c || null;
    // 账号设置页回填（T73.3：密码字段三态语义对齐华为/小米/iCloud）
    if ($("f-username")) {
      $("f-username").value = (c && c.username) || "";
      $("f-password").value = "";
      $("f-password-clear").checked = false;
    }
  },

  credentialPayload() {
    /* T73.3：三语义——勾选清除 → __clear__；留空 → 不含 password 键；
     * 填值 → 新密码（后端 update_account 平台无关，直接支持）。 */
    if (!$("f-username")) return null;
    const payload = { username: $("f-username").value.trim() };
    const pw = $("f-password") ? $("f-password").value : "";
    if ($("f-password-clear") && $("f-password-clear").checked) payload.password = "__clear__";
    else if (pw) payload.password = pw;
    return payload;
  },

  applyCurlCopy() {
    /* T73.4：cURL 导入卡文案（后端 import_session + auth/import-curl 已就绪；
     * 极验/指纹失效环境的保底通道）。 */
    if ($("curl-card-hint")) {
      $("curl-card-hint").textContent = "从已登录荣耀云的浏览器复制登录请求 cURL";
    }
    if ($("curl-card-tip")) {
      $("curl-card-tip").textContent = "Chrome/Edge 开发者工具 → Network → 任意 cloud.honor.com 请求 → 右键「Copy as cURL」→ 粘贴到下面 → 导入（需含 hc_CSRF_Token cookie）。导入后 daemon 约 15 秒内热重载。";
    }
  },
});

/* ---------- 荣耀登录交互（模块内自治，不外泄平台名） ---------- */

/* 极验终态文案：直接告诉用户下一步怎么做（避免只报「不支持」却无出路）。 */
function honorGeeTestHint(msg) {
  const base = String(msg || "");
  if (/极验|geetest|滑块|点选/i.test(base)) {
    return base + "｜请在手机浏览器登录 cloud.honor.com，复制请求 cURL 到下方「导入会话」完成登录";
  }
  return base;
}

/* ---------- T66.7：浏览器登录组件状态卡 ---------- */

let _browserStatusTimer = null;

async function honorRefreshBrowserCard() {
  const stateEl = $("honor-browser-state");
  const tipEl = $("honor-browser-tip");
  const actEl = $("honor-browser-actions");
  const progEl = $("honor-browser-progress");
  if (!stateEl) return;
  try {
    const r = await api("browser/status");
    const lib = r.python_lib || {};
    const c = r.chromium || {};
    const fp = (r.fingerprint || {}).platforms || {};
    const st = c.state || "not_installed";
    const libSt = lib.state || "not_installed";
    const fpOk = !!fp.honor;
    if (st === "ready" && libSt === "installed") {
      stateEl.className = "badge ok";
      stateEl.textContent = fpOk ? "就绪" : "就绪（指纹未采集，登录时自动采）";
      tipEl.textContent = "登录组件已就绪；账密登录将走设备指纹直登（极验免疫）。";
      actEl.style.display = "none";
      progEl.style.display = "none";
    } else if (libSt === "stale" || st === "stale") {
      stateEl.className = "badge warn";
      stateEl.textContent = "需更新";
      const iv = (lib.installed_version || "") + (c.installed_build || "");
      tipEl.textContent = iv && iv.replace(/\(unknown\)|\?/g, "")
        ? "组件版本与应用不匹配（升级后自动重装；也可点按钮手动更新）"
        : "组件版本记录缺失（升级后自动重装）";
      actEl.style.display = "";
      progEl.style.display = "none";
    } else if (libSt === "installing") {
      stateEl.className = "badge warn";
      stateEl.textContent = "安装中…";
      tipEl.textContent = `正在安装 Python 库（约50MB，pip 从最快镜像安装）`;
      actEl.style.display = "none";
      progEl.style.display = "";
      progEl.value = 0;
    } else if (st === "downloading") {
      stateEl.className = "badge warn";
      stateEl.textContent = "下载中…";
      const part = c.part_bytes || 0;
      tipEl.textContent = `正在下载浏览器组件（已 ${Math.round(part / 1048576)}MB / 约110MB，自动多源竞速）`;
      actEl.style.display = "none";
      progEl.style.display = "";
      progEl.value = part / (110 * 1048576);
    } else {
      stateEl.className = "badge off";
      stateEl.textContent = "未安装";
      tipEl.innerHTML = "账密直登需要登录组件（Python 库 + 浏览器，首次登录时自动安装，或现在预装）。" +
        "未安装不影响 cURL 导入等其他登录方式。";
      actEl.style.display = "";
      progEl.style.display = "none";
    }
  } catch (e) {
    stateEl.className = "badge off";
    stateEl.textContent = "状态未知";
    tipEl.textContent = "组件状态查询失败：" + e.message;
  }
}

async function honorInstallBrowser() {
  const btn = $("btn-browser-install");
  if (btn) btn.disabled = true;
  try {
    const r = await api("browser/install", { method: "POST", body: {} });
    toast(r.message || "已开始下载", "ok");
  } catch (e) {
    toast("下载启动失败：" + e.message, "err");
  } finally {
    if (btn) btn.disabled = false;
    honorRefreshBrowserCard();
  }
}

function honorWatchBrowserStatus() {
  if (_browserStatusTimer) clearInterval(_browserStatusTimer);
  honorRefreshBrowserCard();
  _browserStatusTimer = setInterval(honorRefreshBrowserCard, 4000);
}

async function honorStartLogin() {
  const id = curId(); if (!id) return;
  const btn = $("btn-honor-login"); btn.disabled = true;
  try {
    const r = await api(`accounts/${id}/auth/login`, { method: "POST", body: {} });
    honorHandleLoginResult(r);
  } catch (e) {
    const msg = honorGeeTestHint(e.message);
    $("honor-login-tip").textContent = "登录失败：" + msg;
    toast("登录失败：" + msg, "err");  // 补 toast：catch 分支此前只改小字，手机上看不到反馈
  } finally { btn.disabled = false; }
}

async function honorRefreshCaptcha(silent) {
  /* T66.9：图片验证码通道已随直登下线；保留空实现防旧引用报错。 */
}

async function honorSubmitCaptcha() {
  /* T66.9：图片验证码提交已随直登下线；保留空实现防旧引用报错。 */
}

function honorHandleLoginResult(r) {
  if (r.status === "ok") {
    $("honor-login-tip").textContent = r.message || "登录成功";
    toast(r.message || "登录成功", "ok");
    refreshAuth();
    honorHandleGalleryStep(r.gallery_step);
    return;
  }
  const msg = honorGeeTestHint(r.message || "登录失败");
  $("honor-login-tip").textContent = msg;
  toast(msg, "err");
}

/* ---------- T58.5 图库授权（登录第三步） ---------- */

function honorHandleGalleryStep(step) {
  const area = $("honor-gallery-area");
  if (!area) return;
  if (!step || typeof step !== "object") { area.style.display = "none"; return; }
  if (step.authorized) {
    area.style.display = "none";
    honorRenderGalleryBadge("authorized");
    return;
  }
  if (step.triggered) {
    area.style.display = "";
    $("honor-gallery-tip").textContent =
      `短信已发至 ${step.masked_phone || "绑定手机"}，请输入验证码完成图库授权`;
    $("honor-gallery-code").value = "";
    $("honor-gallery-code").focus();
    honorRenderGalleryBadge("pending");
  } else if (step.need_login) {
    area.style.display = "none";
  } else {
    area.style.display = "";
    $("honor-gallery-tip").textContent = "图库需短信二次授权，点击「重发短信」开始";
    honorRenderGalleryBadge("pending");
  }
}

async function honorSubmitGallery() {
  const id = curId(); if (!id) return;
  const code = ($("honor-gallery-code").value || "").trim();
  if (!/^\d{6}$/.test(code)) { toast("请输入 6 位数字验证码", "err"); return; }
  try {
    const r = await api(`accounts/${id}/auth/gallery/sms`, { method: "POST", body: { code } });
    if (r.status === "gallery_authorized") {
      $("honor-gallery-area").style.display = "none";
      $("honor-login-tip").textContent = r.message || "图库授权成功，账号就绪";
      toast(r.message || "图库授权成功", "ok");
      honorRenderGalleryBadge("authorized");
      refreshAuth();
    } else {
      $("honor-gallery-tip").textContent = r.message || "验证码未生效，请重试";
      toast(r.message || "验证码未生效", "err");
    }
  } catch (e) {
    $("honor-gallery-tip").textContent = "提交失败：" + e.message;
  }
}

/* T63.4 → T64.6：冷却倒计时迁移到共享 SmsResendUI（跨平台统一）。 */
let honorResendTimer = null; /* 兼容旧引用（已废弃语义，保留声明防外部调用报错） */
function honorStartResendCountdown(sec) {
  SmsResendUI.startCountdown("btn-honor-resend", sec, "重发短信");
}

async function honorResendGallery() {
  const id = curId(); if (!id) return;
  const btn = $("btn-honor-resend");
  if (btn) btn.disabled = true;
  try {
    const r = await api(`accounts/${id}/auth/gallery/resend`, { method: "POST", body: {} });
    const consumed = await SmsResendUI.handleResendResponse(r, {
      btnId: "btn-honor-resend",
      tipId: "honor-gallery-tip",
      normalText: "重发短信",
      okTip: "短信已发至 绑定手机，请输入验证码完成图库授权",
      onOk: (rr) => { const step = (rr.gallery) || {}; if (step.triggered || step.authorized) honorHandleGalleryStep(step); },
    });
    if (consumed) return;
    const step = (r.gallery) || {};
    if (r.status === "ok" && (step.triggered || step.authorized)) {
      honorHandleGalleryStep(step);
      return;
    }
    const msg = r.message || "重发失败，请稍后再试";
    $("honor-gallery-tip").textContent = msg;
    toast(msg, "err");
  } catch (e) {
    const msg = "重发失败：" + e.message;
    $("honor-gallery-tip").textContent = msg;
    toast(msg, "err");
  } finally {
    /* 冷却路径由共享倒计时接管按钮状态；其余路径立即恢复可点 */
    const ent = SmsResendUI._timers.get("btn-honor-resend");
    if (!ent && btn) btn.disabled = false;
  }
}

function honorRenderGalleryBadge(state) {
  const el = $("honor-gallery-badge"); if (!el) return;
  const map = {
    authorized: '<span class="badge ok">图库已授权</span>',
    pending: '<span class="badge warn">图库待授权</span>',
    expired: '<span class="badge err">图库授权已失效</span>',
    invalid: '<span class="badge err">图库授权已失效，请重新触发短信</span>',
    session_expired: '<span class="badge err">登录已过期，请重新导入 cURL</span>',
    none: '<span class="badge off">图库未授权</span>',
  };
  el.innerHTML = map[state] || map.none;
}

/* T65.5：图库探活得到的真实登录态（覆盖 health.json 陈旧缓存）。
 * null=尚无探活结果（不覆盖）；"session_expired"=会话 401，顶部徽章必须翻红。 */
let honorSessionState = null;

async function honorRefreshGalleryBadge() {
  const id = curId(); if (!id) return;
  try {
    const r = await api(`accounts/${id}/auth/gallery/status`);
    // 后端返回 {gallery: {status:"ok", gallery: {state:"pending"}}}（嵌套两层）；
    // 兼容扁平形态（直接 r.gallery.state）
    const g = r.gallery || {};
    const st = (g.gallery && g.gallery.state) || g.state || "";
    if (st && st !== "unsupported") {
      honorSessionState = st;  // 缓存供 authBadgeOverride 读取
      honorRenderGalleryBadge(st);
      // T62.3：cURL 导入登录后无账密登录的 gallery_step 回调，
      // 若后端已挂起短信挑战（pending），主动显示图库授权区，避免
      // 「重发短信」按钮藏在 display:none 区域导致用户无法进入第三步。
      if (st === "pending") {
        honorHandleGalleryStep({ triggered: true, masked_phone: "" });
      }
    }
  } catch (e) { /* 徽章失败静默 */ }
}
