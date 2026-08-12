// functions/api/admin/2fa.js

import { getSessionToken, isAdminAuthenticated, jsonResponse, errorResponse } from '../../_middleware';
import { buildOtpAuthUri, generateBase32Secret, verifyTotp } from '../../lib/totp';

const SETUP_TTL = 600;
const SECRET_KEY = 'admin_2fa_secret';
const ENABLED_KEY = 'admin_2fa_enabled';

function normalizeBool(value) {
  return String(value) === 'true';
}

async function getStatus(env) {
  const enabled = normalizeBool(await env.NAV_AUTH.get(ENABLED_KEY));
  const secret = await env.NAV_AUTH.get(SECRET_KEY);
  return { enabled, bound: Boolean(secret) };
}

export async function onRequestGet({ request, env }) {
  if (!(await isAdminAuthenticated(request, env))) return errorResponse('Unauthorized', 401);
  return jsonResponse(await getStatus(env));
}

export async function onRequestPost({ request, env }) {
  if (!(await isAdminAuthenticated(request, env))) return errorResponse('Unauthorized', 401);

  const sessionToken = getSessionToken(request);
  if (!sessionToken) return errorResponse('Unauthorized', 401);

  try {
    const body = await request.json();
    const action = String(body?.action || '');

    if (action === 'generate') {
      const secret = generateBase32Secret();
      await env.NAV_AUTH.put(`admin_2fa_setup_${sessionToken}`, secret, { expirationTtl: SETUP_TTL });
      const username = await env.NAV_AUTH.get('admin_username') || 'admin';
      const otpauth = buildOtpAuthUri(secret, username);
      return jsonResponse({ secret, otpauth, expiresIn: SETUP_TTL });
    }

    if (action === 'enable') {
      const secret = await env.NAV_AUTH.get(`admin_2fa_setup_${sessionToken}`);
      const code = String(body?.code || '').trim();
      if (!secret) return errorResponse('绑定信息已过期，请重新生成密钥', 400);
      if (!(await verifyTotp(secret, code))) return errorResponse('验证码错误，请检查认证器时间或验证码', 400);
      await env.NAV_AUTH.put(SECRET_KEY, secret);
      await env.NAV_AUTH.put(ENABLED_KEY, 'true');
      await env.NAV_AUTH.delete(`admin_2fa_setup_${sessionToken}`);
      return jsonResponse({ enabled: true, bound: true });
    }

    if (action === 'disable') {
      const secret = await env.NAV_AUTH.get(SECRET_KEY);
      const code = String(body?.code || '').trim();
      if (!secret) return errorResponse('尚未绑定二次验证', 400);
      if (!(await verifyTotp(secret, code))) return errorResponse('验证码错误，无法关闭二次验证', 400);
      await env.NAV_AUTH.put(ENABLED_KEY, 'false');
      return jsonResponse({ enabled: false, bound: true });
    }

    if (action === 'reset') {
      const secret = await env.NAV_AUTH.get(SECRET_KEY);
      const code = String(body?.code || '').trim();
      if (!secret) return errorResponse('尚未绑定二次验证', 400);
      if (!(await verifyTotp(secret, code))) return errorResponse('当前验证码错误，无法重新绑定', 400);
      const newSecret = generateBase32Secret();
      await env.NAV_AUTH.put(`admin_2fa_setup_${sessionToken}`, newSecret, { expirationTtl: SETUP_TTL });
      const username = await env.NAV_AUTH.get('admin_username') || 'admin';
      const otpauth = buildOtpAuthUri(newSecret, username);
      return jsonResponse({ secret: newSecret, otpauth, expiresIn: SETUP_TTL });
    }

    return errorResponse('未知操作', 400);
  } catch (error) {
    console.error('Admin 2FA error:', error);
    return errorResponse('二次验证操作失败', 500);
  }
}
