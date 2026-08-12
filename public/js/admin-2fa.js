// public/js/admin-2fa.js

(() => {
  const api = '/api/admin/2fa';

  function csrf() {
    return document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
  }

  async function request(method, body) {
    const response = await fetch(api, {
      method,
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf(),
      },
      credentials: 'same-origin',
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.message || '请求失败');
    return data;
  }

  function escapeHtml(value) {
    return String(value || '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
  }

  function ensureStyles() {
    if (document.getElementById('admin-2fa-style')) return;
    const style = document.createElement('style');
    style.id = 'admin-2fa-style';
    style.textContent = `
      #admin2faModal .admin2fa-box { max-width: 560px; }
      .admin2fa-status { padding: 12px 14px; border-radius: 8px; margin: 12px 0 18px; background:#f3f4f6; }
      .admin2fa-status.enabled { background:#ecfdf5; color:#047857; }
      .admin2fa-secret { font-family: ui-monospace,SFMono-Regular,Menlo,monospace; background:#f8fafc; border:1px solid #e5e7eb; padding:10px; border-radius:6px; word-break:break-all; }
      .admin2fa-uri { width:100%; min-height:78px; resize:vertical; margin-top:8px; padding:9px; border:1px solid #ddd; border-radius:6px; font-size:12px; }
      .admin2fa-help { color:#6b7280; font-size:13px; line-height:1.6; }
      .admin2fa-code { width:100%; padding:11px 12px; border:1px solid #ddd; border-radius:6px; font-size:20px; letter-spacing:5px; text-align:center; margin:10px 0; }
      .admin2fa-actions { display:flex; justify-content:flex-end; gap:10px; margin-top:18px; flex-wrap:wrap; }
      .admin2fa-danger { background:#dc2626 !important; color:white !important; }
      .admin2fa-primary { background:#2563eb !important; color:white !important; }
      .admin2fa-muted { background:#f3f4f6 !important; color:#374151 !important; }
      .admin2fa-error { color:#dc2626; font-size:13px; margin-top:8px; }
      .admin2fa-success { color:#047857; font-size:13px; margin-top:8px; }
    `;
    document.head.appendChild(style);
  }

  function modal() {
    let element = document.getElementById('admin2faModal');
    if (element) return element;
    element = document.createElement('div');
    element.id = 'admin2faModal';
    element.className = 'modal';
    element.style.display = 'none';
    element.innerHTML = `
      <div class="modal-content admin2fa-box">
        <span class="modal-close" id="admin2faClose">×</span>
        <h2>管理员二次验证（TOTP）</h2>
        <div id="admin2faContent"></div>
      </div>`;
    document.body.appendChild(element);
    element.querySelector('#admin2faClose').addEventListener('click', () => { element.style.display = 'none'; });
    element.addEventListener('click', (event) => { if (event.target === element) element.style.display = 'none'; });
    return element;
  }

  async function render() {
    const m = modal();
    const content = m.querySelector('#admin2faContent');
    content.innerHTML = '<p class="admin2fa-help">正在读取二次验证状态…</p>';
    m.style.display = 'block';
    try {
      const status = await request('GET');
      if (status.enabled && status.bound) {
        content.innerHTML = `
          <div class="admin2fa-status enabled"><strong>已开启二次验证</strong><br><span class="admin2fa-help">管理员登录时需要密码 + 6 位动态验证码。</span></div>
          <div class="admin2fa-help">如果需要更换身份验证器，请先使用当前验证码验证身份，再重新绑定。</div>
          <div class="admin2fa-actions">
            <button type="button" class="admin2fa-muted" id="admin2faReset">重新绑定</button>
            <button type="button" class="admin2fa-danger" id="admin2faDisable">关闭二次验证</button>
          </div>`;
        content.querySelector('#admin2faDisable').onclick = () => verifyThenDisable(content);
        content.querySelector('#admin2faReset').onclick = () => verifyThenReset(content);
      } else {
        content.innerHTML = `
          <div class="admin2fa-status"><strong>未开启二次验证</strong><br><span class="admin2fa-help">建议开启，可防止管理员密码泄露后直接进入后台。</span></div>
          <div class="admin2fa-actions"><button type="button" class="admin2fa-primary" id="admin2faBind">绑定二次验证</button></div>`;
        content.querySelector('#admin2faBind').onclick = () => beginBinding(content);
      }
    } catch (error) {
      content.innerHTML = `<div class="admin2fa-error">${escapeHtml(error.message)}</div>`;
    }
  }

  async function beginBinding(content) {
    try {
      const data = await request('POST', { action: 'generate' });
      content.innerHTML = `
        <p class="admin2fa-help">请在 Google Authenticator、Microsoft Authenticator、1Password、Aegis 等 TOTP 身份验证器中添加下面的账户。当前版本提供“密钥 / URI”绑定方式，不会把密钥发送给第三方二维码服务。</p>
        <p><strong>密钥</strong></p>
        <div class="admin2fa-secret">${escapeHtml(data.secret)}</div>
        <p><strong>otpauth URI</strong></p>
        <textarea class="admin2fa-uri" readonly>${escapeHtml(data.otpauth)}</textarea>
        <p class="admin2fa-help">绑定后，在下方输入认证器生成的 6 位验证码完成启用。密钥只显示在当前浏览器页面，请不要截图或发送给他人。</p>
        <input class="admin2fa-code" id="admin2faCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000">
        <div id="admin2faMessage"></div>
        <div class="admin2fa-actions">
          <button type="button" class="admin2fa-muted" id="admin2faCancel">取消</button>
          <button type="button" class="admin2fa-primary" id="admin2faConfirm">验证并开启</button>
        </div>`;
      content.querySelector('#admin2faCancel').onclick = render;
      content.querySelector('#admin2faConfirm').onclick = async () => {
        const code = content.querySelector('#admin2faCode').value.trim();
        const message = content.querySelector('#admin2faMessage');
        try {
          await request('POST', { action: 'enable', code });
          message.className = 'admin2fa-success';
          message.textContent = '二次验证已开启。';
          setTimeout(render, 500);
        } catch (error) {
          message.className = 'admin2fa-error';
          message.textContent = error.message;
        }
      };
    } catch (error) {
      content.innerHTML = `<div class="admin2fa-error">${escapeHtml(error.message)}</div>`;
    }
  }

  async function verifyThenDisable(content) {
    content.innerHTML = `
      <p class="admin2fa-help">为防止误操作，请输入当前身份验证器中的 6 位验证码。</p>
      <input class="admin2fa-code" id="admin2faCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000">
      <div id="admin2faMessage"></div>
      <div class="admin2fa-actions"><button type="button" class="admin2fa-muted" id="admin2faCancel">取消</button><button type="button" class="admin2fa-danger" id="admin2faConfirm">确认关闭</button></div>`;
    content.querySelector('#admin2faCancel').onclick = render;
    content.querySelector('#admin2faConfirm').onclick = async () => {
      const message = content.querySelector('#admin2faMessage');
      try {
        await request('POST', { action: 'disable', code: content.querySelector('#admin2faCode').value.trim() });
        message.className = 'admin2fa-success';
        message.textContent = '二次验证已关闭。';
        setTimeout(render, 500);
      } catch (error) {
        message.className = 'admin2fa-error';
        message.textContent = error.message;
      }
    };
  }

  async function verifyThenReset(content) {
    content.innerHTML = `
      <p class="admin2fa-help">请输入当前验证码验证身份。验证通过后会生成新的绑定密钥，旧密钥会立即失效。</p>
      <input class="admin2fa-code" id="admin2faCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000">
      <div id="admin2faMessage"></div>
      <div class="admin2fa-actions"><button type="button" class="admin2fa-muted" id="admin2faCancel">取消</button><button type="button" class="admin2fa-primary" id="admin2faConfirm">验证并重新绑定</button></div>`;
    content.querySelector('#admin2faCancel').onclick = render;
    content.querySelector('#admin2faConfirm').onclick = async () => {
      const message = content.querySelector('#admin2faMessage');
      try {
        const data = await request('POST', { action: 'reset', code: content.querySelector('#admin2faCode').value.trim() });
        content.innerHTML = `
          <p class="admin2fa-help">请把新密钥绑定到新的身份验证器，然后输入新验证码完成绑定。</p>
          <p><strong>新密钥</strong></p><div class="admin2fa-secret">${escapeHtml(data.secret)}</div>
          <p><strong>otpauth URI</strong></p><textarea class="admin2fa-uri" readonly>${escapeHtml(data.otpauth)}</textarea>
          <input class="admin2fa-code" id="admin2faNewCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000">
          <div id="admin2faMessage"></div>
          <div class="admin2fa-actions"><button type="button" class="admin2fa-muted" id="admin2faCancel">取消</button><button type="button" class="admin2fa-primary" id="admin2faConfirmNew">完成重新绑定</button></div>`;
        content.querySelector('#admin2faCancel').onclick = render;
        content.querySelector('#admin2faConfirmNew').onclick = async () => {
          const message2 = content.querySelector('#admin2faMessage');
          try {
            await request('POST', { action: 'enable', code: content.querySelector('#admin2faNewCode').value.trim() });
            message2.className = 'admin2fa-success';
            message2.textContent = '二次验证已重新绑定。';
            setTimeout(render, 500);
          } catch (error2) {
            message2.className = 'admin2fa-error';
            message2.textContent = error2.message;
          }
        };
      } catch (error) {
        message.className = 'admin2fa-error';
        message.textContent = error.message;
      }
    };
  }

  function addButton() {
    if (document.getElementById('admin2faBtn')) return;
    const settingsButton = document.getElementById('settingsBtn');
    if (!settingsButton || !settingsButton.parentElement) return;
    const button = document.createElement('button');
    button.id = 'admin2faBtn';
    button.type = 'button';
    button.className = settingsButton.className;
    button.textContent = '二次验证';
    button.title = '管理管理员 TOTP 二次验证';
    button.addEventListener('click', render);
    settingsButton.parentElement.insertBefore(button, settingsButton);
  }

  ensureStyles();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', addButton);
  else addButton();
})();
