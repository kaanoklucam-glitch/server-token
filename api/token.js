import { createHmac, timingSafeEqual } from 'node:crypto';

const API_VERSION = '2026-10';
const SHOP_PATTERN = /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/;

class RequestError extends Error {
  constructor(status, error, message) {
    super(message);
    this.status = status;
    this.error = error;
  }
}

function need(body, ...names) {
  const missing = names.filter((name) => typeof body[name] !== 'string' || !body[name].trim());
  if (missing.length) {
    throw new RequestError(400, 'missing_parameter', `Eksik bilgi: ${missing.join(', ')}`);
  }
  return names.map((name) => body[name].trim());
}

// Secret ve token yalnızca Shopify'a gidebilir; başka adresler reddedilir.
function checkShop(value) {
  const shop = String(value || '').trim().toLowerCase();
  if (!SHOP_PATTERN.test(shop)) {
    throw new RequestError(400, 'invalid_shop', 'Mağaza adresi magaza.myshopify.com biçiminde olmalı.');
  }
  return shop;
}

async function callShopify(url, init) {
  let response;
  try {
    // Yönlendirme izlenmez: secret başka bir adrese taşınmasın.
    response = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(8000) });
  } catch {
    throw new RequestError(502, 'shopify_unreachable', "Shopify'a ulaşılamadı. Biraz sonra tekrar dene.");
  }

  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    // OAuth hataları JSON yerine "Oauth error kod: açıklama" metniyle gelebiliyor.
    const oauthError = text.match(/oauth error (\w+)(?::\s*([^<\n]+))?/i);
    if (oauthError) {
      throw new RequestError(response.status >= 400 ? response.status : 502, oauthError[1], oauthError[2]?.trim() || oauthError[1]);
    }
    if (response.status === 404 || (response.status >= 300 && response.status < 400)) {
      throw new RequestError(404, 'shop_not_found', 'Bu adreste mağaza bulunamadı. .myshopify.com adresini kontrol et.');
    }
    throw new RequestError(response.status >= 400 ? response.status : 502, 'unexpected_response',
      `Shopify beklenmeyen bir yanıt verdi (HTTP ${response.status}).`);
  }
  return { status: response.status, ok: response.ok, data };
}

async function requestToken(shop, params) {
  const { status, ok, data } = await callShopify(`https://${shop}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(params).toString(),
  });

  if (!ok || !data.access_token) {
    const detail = data.error_description || data.errors || data.error || 'Token alınamadı.';
    throw new RequestError(status >= 400 ? status : 502, data.error || 'token_request_failed',
      typeof detail === 'string' ? detail : JSON.stringify(detail));
  }

  return {
    shop,
    access_token: data.access_token,
    scope: data.scope || '',
    expires_in: data.expires_in ?? null,
    refresh_token: data.refresh_token ?? null,
    refresh_token_expires_in: data.refresh_token_expires_in ?? null,
  };
}

function verifyHmac(params, secret) {
  const received = Buffer.from(params.get('hmac') || '', 'utf8');
  const message = [...params.entries()]
    .filter(([key]) => key !== 'hmac' && key !== 'signature')
    .map(([key, value]) => `${key}=${value}`)
    .sort()
    .join('&');
  const expected = Buffer.from(createHmac('sha256', secret).update(message).digest('hex'), 'utf8');
  return received.length === expected.length && timingSafeEqual(received, expected);
}

const actions = {
  // App ile mağaza aynı organizasyondaysa: onay linki gerekmez.
  async client_credentials(body) {
    const [client_id, client_secret] = need(body, 'client_id', 'client_secret');
    return requestToken(checkShop(body.shop), { grant_type: 'client_credentials', client_id, client_secret });
  },

  // Müşteri mağazası: onaydan dönen adresteki kod token'a çevrilir.
  async authorization_code(body) {
    const [client_id, client_secret, callback_query, state] =
      need(body, 'client_id', 'client_secret', 'callback_query', 'state');
    const params = new URLSearchParams(callback_query);
    const shop = checkShop(params.get('shop'));

    if (params.get('state') !== state) {
      throw new RequestError(400, 'state_mismatch', 'Bu dönüş adresi oluşturduğun linke ait değil. Yeni link oluştur.');
    }
    if (!verifyHmac(params, client_secret)) {
      throw new RequestError(400, 'hmac_mismatch', 'Dönüş adresi doğrulanamadı. Client Secret yanlış ya da adres eksik kopyalanmış olabilir.');
    }
    const [code] = need({ code: params.get('code') }, 'code');

    // 1 Aralık 2026 ve sonrasında açılan app'lerde süreli token zorunlu.
    return requestToken(shop, { client_id, client_secret, code, expiring: body.non_expiring === true ? '0' : '1' });
  },

  async refresh_token(body) {
    const [client_id, client_secret, refresh_token] = need(body, 'client_id', 'client_secret', 'refresh_token');
    return requestToken(checkShop(body.shop), { grant_type: 'refresh_token', client_id, client_secret, refresh_token });
  },

  // Yalnızca mağaza adını okur, hiçbir şeyi değiştirmez.
  async test(body) {
    const [access_token] = need(body, 'access_token');
    const { status, ok, data } = await callShopify(`https://${checkShop(body.shop)}/admin/api/${API_VERSION}/graphql.json`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Shopify-Access-Token': access_token },
      body: JSON.stringify({ query: '{ shop { name myshopifyDomain } }' }),
    });
    const shop = data.data?.shop;
    if (!ok || !shop) {
      const detail = Array.isArray(data.errors) ? data.errors.map((e) => e.message).join(' ') : data.errors;
      throw new RequestError(status >= 400 ? status : 502, 'test_failed', typeof detail === 'string' ? detail : 'Token kabul edilmedi.');
    }
    return { name: shop.name, domain: shop.myshopifyDomain };
  },
};

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'method_not_allowed', message: 'Yalnızca POST kabul edilir.' });
  }

  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    if (!Object.hasOwn(actions, body.action)) {
      throw new RequestError(400, 'invalid_action', 'Geçersiz işlem.');
    }
    return res.status(200).json(await actions[body.action](body));
  } catch (err) {
    if (err instanceof RequestError) {
      return res.status(err.status).json({ error: err.error, message: err.message });
    }
    return res.status(500).json({ error: 'internal_error', message: 'Beklenmeyen bir hata oluştu.' });
  }
}
