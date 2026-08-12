// functions/admin/login.js

import { timingSafeEqual, checkLoginRateLimit, recordLoginFailure, clearLoginFailures, buildSessionCookie } from '../_middleware';
import { getTurnstileConfig, verifyTurnstileToken } from '../lib/turnstile';
import { verifyTotp } from '../lib/totp';

function escapeHTML(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function createAdminSession(env, ttl = 86400) {
  const token = crypto.randomUUID();
  await env.NAV_AUTH.put(`session_${token}`, Date.now().toString(), { expirationTtl: ttl });
  return token;
}

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_SECONDS = 600;
const ALLOWED_LOGIN_DURATIONS = new Set([1, 7, 30, 60, 90]);
const TWO_FA_PENDING_TTL = 300;

function pendingCookie(token, maxAge = TWO_FA_PENDING_TTL) {
  return `admin_2fa_pending=${token}; Max-Age=${maxAge}; Path=/; HttpOnly; Secure; SameSite=Lax`;
}

function getPendingToken(request) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/admin_2fa_pending=([^;]+)/);
  return match ? match[1] : null;
}

function renderOtpPage(message = '') {
  const safeMessage = message ? escapeHTML(message) : '';
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>二次验证</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    html, body { height: 100%; margin: 0; padding: 0; font-family: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
    body { display:flex; justify-content:center; align-items:center; background:#f8f9fa; padding:1rem; }
    .login-container { background:#fff; padding:2rem; border-radius:8px; box-shadow:0 10px 30px rgba(15,23,42,.08); width:100%; max-width:380px; }
    h1 { font-size:1.65rem; text-align:center; margin:0 0 .75rem; color:#333; }
    p { color:#666; text-align:center; font-size:.9rem; line-height:1.5; margin:0 0 1.5rem; }
    input { width:100%; padding:.95rem 1rem; border:1px solid #ddd; border-radius:6px; font-size:1.4rem; letter-spacing:.35rem; text-align:center; }
    input:focus { border-color:#7209b7; outline:none; box-shadow:0 0 0 3px rgba(114,9,183,.15); }
    button { width:100%; margin-top:1rem; padding:.875rem; background:#7209b7; color:#fff; border:0; border-radius:6px; font-size:1rem; cursor:pointer; }
    .error-message { color:#dc3545; font-size:.875rem; margin-top:.75rem; text-align:center; }
    .back-link { display:block; text-align:center; margin-top:1.5rem; color:#7209b7; text-decoration:none; font-size:.875rem; }
  </style>
</head>
<body>
  <div class="login-container">
    <h1>二次验证</h1>
    <p>请输入身份验证器中的 6 位验证码。</p>
    <form method="post" action="/admin/login" autocomplete="off">
      <input type="hidden" name="action" value="verify_2fa">
      <input id="code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" autofocus required>
      ${safeMessage ? `<div class="error-message">${safeMessage}</div>` : ''}
      <button type="submit">验证并登录</button>
    </form>
    <a href="/admin/login" class="back-link">返回账号登录</a>
  </div>
</body>
</html>`;
  return new Response(html, {
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function renderLoginPage(message = '', env = {}) {
  const hasError = Boolean(message);
  const safeMessage = hasError ? escapeHTML(message) : '';
  const { siteKey, isConfigured, isComplete } = getTurnstileConfig(env);
  const shouldRenderTurnstile = isConfigured && siteKey;
  const turnstileScript = shouldRenderTurnstile
    ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
    : '';
  const turnstileWidget = shouldRenderTurnstile
    ? `<div class="form-group turnstile-group"><div class="cf-turnstile" data-sitekey="${escapeHTML(siteKey)}" data-theme="auto"></div></div>`
    : '';
  const configWarning = isConfigured && !isComplete
    ? '<div class="error-message">Turnstile 配置不完整，请同时设置 Site Key 和 Secret Key</div>'
    : '';

  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>管理员登录</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    html, body { height: 100%; margin: 0; padding: 0; font-family: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
    body { display: flex; justify-content: center; align-items: center; background-color: #f8f9fa; padding: 1rem; }
    .login-container { background-color: white; padding: 2rem; border-radius: 8px; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.08); width: 100%; max-width: 380px; animation: fadeIn 0.5s ease-out; }
    @keyframes fadeIn { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: translateY(0); } }
    .login-title { font-size: 1.75rem; font-weight: 700; text-align: center; margin: 0 0 1.5rem 0; color: #333; }
    .form-group { margin-bottom: 1.25rem; }
    .turnstile-group { display: flex; justify-content: center; min-height: 65px; margin-bottom: 1rem; }
    label { display: block; margin-bottom: 0.5rem; font-weight: 500; color: #555; }
    input[type="text"], input[type="password"] { width: 100%; padding: 0.875rem 1rem; border: 1px solid #ddd; border-radius: 6px; font-size: 1rem; transition: border-color 0.2s, box-shadow 0.2s; }
    input:focus { border-color: #7209b7; outline: none; box-shadow: 0 0 0 3px rgba(114, 9, 183, 0.15); }
    button { width: 100%; padding: 0.875rem; background-color: #7209b7; color: white; border: none; border-radius: 6px; font-size: 1rem; font-weight: 500; cursor: pointer; transition: background-color 0.2s, transform 0.1s; }
    button:hover { background-color: #5a067c; }
    button:active { transform: scale(0.98); }
    .error-message { color: #dc3545; font-size: 0.875rem; margin-top: 0.5rem; text-align: center; }
    .back-link { display: block; text-align: center; margin-top: 1.5rem; color: #7209b7; text-decoration: none; font-size: 0.875rem; }
    .back-link:hover { text-decoration: underline; }
  </style>
  ${turnstileScript}
</head>
<body>
  <div class="login-container">
    <h1 class="login-title">管理员登录</h1>
    <form method="post" action="/admin/login" novalidate>
      <div class="form-group"><label for="username">用户名</label><input type="text" id="username" name="username" required autocomplete="username" autofocus></div>
      <div class="form-group"><label for="password">密码</label><input type="password" id="password" name="password" required autocomplete="current-password"></div>
      <div class="form-group"><label for="duration">登录有效期</label><select id="duration" name="duration" style="width:100%;padding:.875rem 1rem;border:1px solid #ddd;border-radius:6px;font-size:1rem;background-color:white;"><option value="1">1 天</option><option value="7">7 天</option><option value="30">30 天</option><option value="60">60 天</option><option value="90">90 天</option></select></div>
      ${turnstileWidget}
      ${configWarning}
      ${hasError ? `<div class="error-message">${safeMessage}</div>` : ''}
      <button type="submit">登 录</button>
    </form>
    <a href="/" class="back-link">返回首页</a>
  </div>
  <script>
    const durationSelect = document.getElementById('duration');
    const savedDuration = localStorage.getItem('login_duration');
    if (savedDuration) durationSelect.value = savedDuration;
    document.querySelector('form').addEventListener('submit', function() { localStorage.setItem('login_duration', durationSelect.value); });
  </script>
</body>
</html>`;

  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const error = url.searchParams.get('error');
  return renderLoginPage(error || '', env);
}

export async function onRequestPost(context) {
  const { request, env } = context;

  try {
    const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || 'unknown';
    const { locked } = await checkLoginRateLimit(env, ip, MAX_LOGIN_ATTEMPTS, LOCKOUT_SECONDS);
    if (locked) return renderLoginPage('登录尝试过于频繁，请 10 分钟后再试', env);

    const formData = await request.formData();
    const action = String(formData.get('action') || '');

    if (action === 'verify_2fa') {
      const pendingToken = getPendingToken(request);
      if (!pendingToken) return renderLoginPage('二次验证会话已过期，请重新登录', env);
      const pendingRaw = await env.NAV_AUTH.get(`admin_2fa_pending_${pendingToken}`);
      if (!pendingRaw) return renderLoginPage('二次验证会话已过期，请重新登录', env);
      const pending = JSON.parse(pendingRaw);
      const secret = await env.NAV_AUTH.get('admin_2fa_secret');
      const enabled = String(await env.NAV_AUTH.get('admin_2fa_enabled')) === 'true';
      if (!enabled || !secret) return renderLoginPage('二次验证配置异常，请重新登录', env);
      const valid = await verifyTotp(secret, String(formData.get('code') || ''));
      if (!valid) {
        await recordLoginFailure(env, ip, MAX_LOGIN_ATTEMPTS, LOCKOUT_SECONDS);
        return renderOtpPage('验证码错误，请重试');
      }
      await clearLoginFailures(env, ip);
      await env.NAV_AUTH.delete(`admin_2fa_pending_${pendingToken}`);
      const token = await createAdminSession(env, Number(pending.ttl) || 86400);
      const csrfToken = crypto.randomUUID();
      await env.NAV_AUTH.put(`csrf_${token}`, csrfToken, { expirationTtl: Number(pending.ttl) || 86400 });
      return new Response(null, {
        status: 302,
        headers: {
          'Location': '/admin',
          'Set-Cookie': `${buildSessionCookie(token, { maxAge: Number(pending.ttl) || 86400 })}, ${pendingCookie('', 0)}`,
        },
      });
    }

    const name = (formData.get('username') || '').trim();
    const password = (formData.get('password') || '').trim();
    const durationDays = Number(formData.get('duration') || '1');
    if (!ALLOWED_LOGIN_DURATIONS.has(durationDays)) return renderLoginPage('登录有效期无效', env);
    const ttl = durationDays * 86400;
    const turnstileToken = String(formData.get('cf-turnstile-response') || '').trim();

    if (!name || !password) return renderLoginPage('请输入用户名和密码', env);

    const turnstileResult = await verifyTurnstileToken(turnstileToken, env, ip);
    if (!turnstileResult.ok) return renderLoginPage(turnstileResult.message, env);

    const storedUsername = await env.NAV_AUTH.get('admin_username');
    const storedPassword = await env.NAV_AUTH.get('admin_password');
    if (!storedUsername || !storedPassword) {
      console.error('Admin credentials not found in KV');
      return renderLoginPage('系统配置错误，请联系管理员', env);
    }

    const isValid = timingSafeEqual(name, storedUsername) && timingSafeEqual(password, storedPassword);
    if (isValid) {
      const twoFaEnabled = String(await env.NAV_AUTH.get('admin_2fa_enabled')) === 'true';
      const twoFaSecret = await env.NAV_AUTH.get('admin_2fa_secret');
      await clearLoginFailures(env, ip);

      if (twoFaEnabled && twoFaSecret) {
        const pendingToken = crypto.randomUUID();
        await env.NAV_AUTH.put(`admin_2fa_pending_${pendingToken}`, JSON.stringify({ username: name, ttl, createdAt: Date.now() }), { expirationTtl: TWO_FA_PENDING_TTL });
        return new Response(renderOtpPage().body, {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'Set-Cookie': pendingCookie(pendingToken),
          },
        });
      }

      const token = await createAdminSession(env, ttl);
      const csrfToken = crypto.randomUUID();
      await env.NAV_AUTH.put(`csrf_${token}`, csrfToken, { expirationTtl: ttl });
      return new Response(null, {
        status: 302,
        headers: { 'Location': '/admin', 'Set-Cookie': buildSessionCookie(token, { maxAge: ttl }) },
      });
    }

    await recordLoginFailure(env, ip, MAX_LOGIN_ATTEMPTS, LOCKOUT_SECONDS);
    return renderLoginPage('账号或密码错误，请重试', env);
  } catch (e) {
    console.error('Login error:', e);
    return renderLoginPage('登录处理出错，请稍后重试', env);
  }
}
