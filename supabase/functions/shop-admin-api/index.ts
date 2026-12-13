// Supabase Edge Function: shop-admin-api
// Verifies Firebase Admin ID token (project: elegets-ai + admin email allowlist)
// and manages shop_products, shop_offers, shop_settings, shop_orders, and shop_tickets.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const ALLOWED_ADMIN_EMAILS = new Set([
  'contact.elegets@gmail.com',
  'internships.elegets@gmail.com',
  'pavankumarmadeti143@gmail.com',
]);

const FIREBASE_PROJECT_ID = 'elegets-ai';
const FIREBASE_JWKS_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

function base64UrlToUint8Array(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(b64url.length / 4) * 4, '=');
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function verifyFirebaseAdminToken(token: string): Promise<{ email: string }> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT format');
  const header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[1])));

  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= now) throw new Error('Token expired');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('Invalid audience');
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new Error('Invalid issuer');

  const jwksRes = await fetch(FIREBASE_JWKS_URL);
  if (!jwksRes.ok) throw new Error('Failed to fetch Firebase JWKS');
  const { keys } = await jwksRes.json();
  const jwk = keys.find((k: { kid?: string }) => k.kid === header.kid);
  if (!jwk) throw new Error('Matching JWK not found');

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const signature = base64UrlToUint8Array(parts[2]);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, signature, signingInput);
  if (!valid) throw new Error('Invalid token signature');

  const email = String(payload.email || '').toLowerCase();
  if (!email || !payload.email_verified || !ALLOWED_ADMIN_EMAILS.has(email)) {
    throw new Error('Unauthorized admin account');
  }
  return { email };
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405);

  try {
    const authHeader = req.headers.get('Authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) return jsonResponse({ error: 'Missing Authorization bearer token' }, 401);
    await verifyFirebaseAdminToken(token);

    const supabaseUrl = Deno.env.get('SUPABASE_URL');
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    if (!supabaseUrl || !serviceRoleKey) return jsonResponse({ error: 'Server config missing' }, 500);

    const supabase = createClient(supabaseUrl, serviceRoleKey);
    const body = await req.json();
    const action = String(body.action || '');

    if (action === 'dashboard_bundle') {
      const [ordersRes, productsRes, offersRes, ticketsRes, settingsRes] = await Promise.all([
        supabase.from('shop_orders').select('*').order('created_at', { ascending: false }),
        supabase.from('shop_products').select('*').order('created_at', { ascending: false }),
        supabase.from('shop_offers').select('*').order('created_at', { ascending: false }),
        supabase.from('shop_tickets').select('*').order('created_at', { ascending: false }),
        supabase.from('shop_settings').select('*').eq('id', 1).maybeSingle(),
      ]);
      return jsonResponse({
        orders: ordersRes.data || [],
        products: productsRes.data || [],
        offers: offersRes.data || [],
        tickets: ticketsRes.data || [],
        settings: settingsRes.data || null,
      });
    }

    if (action === 'save_product') {
      const p = body.product || {};
      const record = {
        sku: String(p.sku || '').trim(),
        name: String(p.name || '').trim(),
        category: String(p.category || 'Microcontrollers').trim(),
        price: Number(p.price),
        mrp: p.mrp ? Number(p.mrp) : null,
        stock: Math.max(0, parseInt(p.stock ?? 0, 10)),
        image_url: String(p.image_url || '').trim() || null,
        short_desc: String(p.short_desc || '').trim() || null,
        specs: Array.isArray(p.specs) ? p.specs : [],
        is_active: p.is_active !== false,
        updated_at: new Date().toISOString(),
      };
      if (!record.sku || !record.name || !Number.isFinite(record.price) || record.price < 0) {
        return jsonResponse({ error: 'Valid SKU, Name, and Price are required.' }, 400);
      }
      const res = p.id
        ? await supabase.from('shop_products').update(record).eq('id', Number(p.id)).select('*').single()
        : await supabase.from('shop_products').insert([record]).select('*').single();
      if (res.error) return jsonResponse({ error: res.error.message }, 400);
      return jsonResponse({ product: res.data });
    }

    if (action === 'delete_product') {
      const { error } = await supabase.from('shop_products').delete().eq('id', Number(body.id));
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ deleted: true });
    }

    if (action === 'update_order') {
      const o = body.order || {};
      const { data, error } = await supabase
        .from('shop_orders')
        .update({
          order_status: o.order_status,
          payment_status: o.payment_status,
          tracking_carrier: o.tracking_carrier || null,
          tracking_number: o.tracking_number || null,
          admin_notes: o.admin_notes || null,
          updated_at: new Date().toISOString(),
        })
        .eq('id', Number(o.id))
        .select('*')
        .single();
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ order: data });
    }

    if (action === 'save_offer') {
      const f = body.offer || {};
      const record = {
        code: String(f.code || '').trim().toUpperCase(),
        title: String(f.title || '').trim(),
        discount_type: f.discount_type === 'FLAT' ? 'FLAT' : 'PERCENT',
        discount_value: Number(f.discount_value),
        min_order_amount: Math.max(0, Number(f.min_order_amount || 0)),
        max_discount: f.max_discount ? Number(f.max_discount) : null,
        is_active: f.is_active !== false,
        expires_at: f.expires_at || null,
      };
      if (!record.code || !record.title || !Number.isFinite(record.discount_value) || record.discount_value <= 0) {
        return jsonResponse({ error: 'Valid code, title, and positive discount value are required.' }, 400);
      }
      const res = f.id
        ? await supabase.from('shop_offers').update(record).eq('id', Number(f.id)).select('*').single()
        : await supabase.from('shop_offers').insert([record]).select('*').single();
      if (res.error) return jsonResponse({ error: res.error.message }, 400);
      return jsonResponse({ offer: res.data });
    }

    if (action === 'delete_offer') {
      const { error } = await supabase.from('shop_offers').delete().eq('id', Number(body.id));
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ deleted: true });
    }

    if (action === 'update_ticket') {
      const t = body.ticket || {};
      const { data, error } = await supabase
        .from('shop_tickets')
        .update({
          status: t.status,
          admin_reply: t.admin_reply || null,
          updated_at: new Date().toISOString(),
        })
        .eq('id', Number(t.id))
        .select('*')
        .single();
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ ticket: data });
    }

    if (action === 'save_settings') {
      const s = body.settings || {};
      const { data, error } = await supabase
        .from('shop_settings')
        .upsert([{
          id: 1,
          cod_enabled: Boolean(s.cod_enabled),
          razorpay_enabled: Boolean(s.razorpay_enabled),
          razorpay_test_mode: Boolean(s.razorpay_test_mode),
          upi_qr_enabled: Boolean(s.upi_qr_enabled),
          upi_id: String(s.upi_id || '6302085024-6@ybl').trim(),
          upi_name: String(s.upi_name || 'Elegets Electronics').trim(),
          free_shipping_above: Math.max(0, Number(s.free_shipping_above || 0)),
          shipping_fee: Math.max(0, Number(s.shipping_fee || 0)),
          store_notice: String(s.store_notice || '').trim(),
          updated_at: new Date().toISOString(),
        }], { onConflict: 'id' })
        .select('*')
        .single();
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ settings: data });
    }

    return jsonResponse({ error: `Unsupported action: ${action}` }, 400);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected error';
    const status = /unauthorized|token|signature|audience|issuer|expired/i.test(msg) ? 401 : 400;
    return jsonResponse({ error: msg }, status);
  }
});
