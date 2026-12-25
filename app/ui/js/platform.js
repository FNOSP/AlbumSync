"use strict";
/* 平台 UI 注册表：每个云相册平台一个独立模块，杜绝平台内容互相渗透。
 *
 * 新增平台 = 新建 js/platform-<id>.js 并 PlatformUI.register(<id>, {...})，
 * 通用页面（index.html）只调用本注册表，不出现任何平台名/平台分支。
 *
 * 模块对象接口约定（全部可选，按平台能力实现）：
 *   label              平台显示名（账号列表徽章 / 总览列 / 备份面板 / 向导）
 *   userIdLabel        认证状态里用户 ID 的显示标签（如「华为用户 ID」）
 *   wizardDesc         新建向导平台选项的副标题
 *   wizardCredHtml()   向导第一步凭据字段 HTML（不支持密码登录的平台返回 ""）
 *   collectWizardCred() 向导提交时收集凭据 {username, password}
 *   wizardFinishHint() 向导完成页的平台指引 HTML
 *   authSummaryRows(a) 认证状态平台差异行 [[label, valueHtml], ...]
 *   renderAuthMethods(accountId)  登录方式卡渲染到 #auth-methods-mount（按账号幂等）
 *   onAuthRefresh(a)   auth/status 刷新后的钩子（如华为 pending_2fa 弹 2FA 面板）
 *   authBadgeOverride()  顶部登录态徽章覆盖（返回 {ok, text, cls} 或 null；
 *                        如荣耀图库探活发现会话 401 → 覆盖绿徽章为「登录已过期」）
 *   applyCurlCopy()    cURL 导入卡的平台文案（#curl-card-hint / #curl-card-tip）
 *   renderSettingsCred(mount, accountId) 设置页凭据区渲染（按账号幂等）
 *   onConfigLoaded(c)  loadConfig 时回填本平台凭据字段
 *   credentialPayload() saveConfig 时收集凭据字段（无则返回 null）
 *   albumTip()         相册页平台行为差异提示（可空）
 *
 * 约定：模块渲染的 DOM 由模块自治（含事件绑定），通用层只提供挂载点并在
 * openAccount 时调用 resetMounts() 复位幂等缓存。工具函数（$/esc/api/toast/
 * fmtTs）由 index.html 主脚本提供，模块仅在运行时调用。
 */
const PlatformUI = {
  _mods: new Map(),

  register(id, mod) { this._mods.set(id, mod); },

  get(id) { return this._mods.get(id) || null; },

  ids() { return Array.from(this._mods.keys()); },

  /* 注册顺序第一个平台 = 新建向导默认平台（与后端 DEFAULT_PLATFORM 一致） */
  defaultId() { return this._mods.keys().next().value || ""; },

  /* 当前账号的平台模块（无账号 / 未知平台返回 null） */
  current() { return this.get(typeof curPlatform === "function" ? curPlatform() : ""); },

  label(id) { const m = this._mods.get(id); return m ? m.label : (id || "-"); },

  labelsText() { return Array.from(this._mods.values()).map(m => m.label).join(" / "); },

  /* 账号切换时复位各模块的按账号幂等缓存（强制重建挂载内容） */
  resetMounts() {
    for (const m of this._mods.values()) {
      m._mountedFor = null;
      m._credFor = null;
    }
  },

  /* 生成新建向导的平台单选卡片组 HTML（T70.6：radio ≥18px + 整卡可点热区 ≥44px） */
  wizardPlatformCards(selectedId) {
    return Array.from(this._mods.entries()).map(([pid, m], i) => `
      <label style="display:flex;gap:10px;align-items:flex-start;border:1px solid var(--border);border-radius:8px;padding:12px 14px;cursor:pointer;min-height:44px;flex:1 1 150px">
        <input type="radio" name="w-platform" value="${esc(pid)}" ${((selectedId || this.defaultId()) === pid) ? "checked" : ""} style="margin-top:2px;cursor:pointer;width:18px;height:18px;flex:none;accent-color:var(--accent)" onchange="wizInputPlatform('${esc(pid)}')">
        <span style="min-width:0"><b>${esc(m.label)}</b><br><span class="tip">${esc(m.wizardDesc || "")}</span></span></label>`).join("");
  },

  /* 相册页平台提示拼接 */
  albumTipsText() {
    const tips = Array.from(this._mods.values()).map(m => m.albumTip ? m.albumTip() : "").filter(Boolean);
    return tips.length ? "注：" + tips.join("；") + "。" : "";
  },
};

/* T64.6：跨平台短信/验证码重发交互（R-008 方案 A）。
 *
 * 统一三态语义（与后端 scheduler 对齐）：
 *   status=ok        → toast「短信已重新发送」（ok 样式）
 *   status=cooldown  → toast 剩余时间 + 按钮倒计时禁用 + 提示区内嵌红字
 *                      「仍要强制重发」链接（点击 confirm 确认风控风险 →
 *                      POST auth/sms/force-resend）
 *   其他/error       → toast 失败信息（err 样式）
 *
 * 按钮与提示区由各平台模块提供 DOM id；本层只做行为，不渲染平台内容。
 */
const SmsResendUI = {
  _timers: new Map(),

  /* 倒计时禁用按钮（秒级刷新；到期自动恢复文案与可点）。幂等：同 key 重复调用先清旧。 */
  startCountdown(btnId, sec, normalText) {
    const btn = document.getElementById(btnId);
    if (!btn || !(sec > 0)) return;
    this.stopCountdown(btnId);
    const end = Date.now() + sec * 1000;
    const tick = () => {
      const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      if (left === 0) { this.stopCountdown(btnId); return; }
      btn.disabled = true;
      const m = Math.floor(left / 60);
      const s = String(left % 60).padStart(2, "0");
      btn.textContent = `${m}分${s}秒后重发`;
    };
    tick();
    const t = setInterval(tick, 1000);
    this._timers.set(btnId, { timer: t, btn, normalText: normalText || "重发验证码" });
  },

  stopCountdown(btnId) {
    const ent = this._timers.get(btnId);
    if (!ent) return;
    clearInterval(ent.timer);
    this._timers.delete(btnId);
    ent.btn.disabled = false;
    ent.btn.textContent = ent.normalText;
  },

  /* 冷却提示 + 内嵌强制链接（写入平台提示区元素）。 */
  cooldownWithForceLink(tipEl, msg, sec, opts) {
    if (!tipEl) return;
    const o = opts || {};
    const forceApi = o.forceApi || `accounts/${curId()}/auth/sms/force-resend`;
    const afterForce = o.afterForce || function () {};
    /* afterForce 挂 window 供内联 onclick 读取（闭包不能序列化进 onclick 字符串） */
    window._smsForceAfter = afterForce;
    tipEl.innerHTML = `${esc(msg)} ` +
      `<a href="#" style="color:var(--danger,#c0392b);font-size:12px" ` +
      `onclick="SmsResendUI.forceResend('${esc(forceApi)}');return false">仍要强制重发</a>`;
  },

  async forceResend(forceApi) {
    const after = window._smsForceAfter || function () {};
    if (!confirm("冷却期内重发可能触发平台风控（账号被临时锁定等）。\n确定强制重新发送验证码？")) {
      return;
    }
    try {
      const r = await api(forceApi, { method: "POST", body: {} });
      if (r.status === "ok") {
        toast("已强制重新发送（已记录操作日志）", "ok");
        this.stopCountdownAll();
        after(r);
      } else {
        const msg = r.message || (r.result && r.result.message) || "强制重发失败";
        toast(msg, "err");
      }
    } catch (e) {
      toast("强制重发失败：" + e.message, "err");
    }
  },

  stopCountdownAll() {
    for (const key of Array.from(this._timers.keys())) this.stopCountdown(key);
  },

  /* 平台模块通用入口：处理重发响应三态。
   * opts: {btnId, tipId, normalText, forceApi, afterForce, onOk, onCooldown}
   * 返回 true=已消费响应（ok/cooldown），false=未识别（调用方自理）。 */
  async handleResendResponse(r, opts) {
    const o = opts || {};
    const tipEl = o.tipId ? document.getElementById(o.tipId) : null;
    if (r.status === "cooldown") {
      const sec = Number(r.cooldown_remaining_sec || 0);
      const m = Math.floor(sec / 60);
      const s = String(sec % 60).padStart(2, "0");
      const msg = r.message || (sec > 0 ? `请 ${m} 分 ${s} 秒后重试` : "请稍后再试");
      toast(msg, "err");
      this.cooldownWithForceLink(tipEl, msg, sec, o);
      if (sec > 0 && o.btnId) this.startCountdown(o.btnId, sec, o.normalText);
      if (o.onCooldown) o.onCooldown(r);
      return true;
    }
    if (r.status === "ok") {
      toast("短信已重新发送", "ok");
      if (tipEl && o.okTip) tipEl.textContent = o.okTip;
      if (o.onOk) o.onOk(r);
      return true;
    }
    return false; /* error/其他：调用方自行 toast */
  },
};
