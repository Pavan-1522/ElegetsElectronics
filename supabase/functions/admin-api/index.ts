// Supabase Edge Function: admin-api
// Verifies Firebase Admin ID token (project: elegets-ai) and executes
// parameterized Supabase operations using SUPABASE_SERVICE_ROLE_KEY.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const ALLOWED_ADMIN_EMAILS = new Set([
  'contact.elegets@gmail.com',
  'internships.elegets@gmail.com',
  'pavankumarmadeti143@gmail.com',
]);

const ALLOWED_TABLES = new Set([
  'projects',
  'project_payments',
  'payment_settings',
  'internship_applications',
  'internships',
  'certificates',
  'bulk_orders',
  'bulk_catalog_overrides',
  'employees',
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
  if (!payload.sub) throw new Error('Missing subject');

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
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ data: null, error: { message: 'Method not allowed' } }, 405);
  }

  try {
    const authHeader = req.headers.get('Authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      return jsonResponse({ data: null, error: { message: 'Missing Authorization bearer token' } }, 401);
    }
    await verifyFirebaseAdminToken(token);

    const supabaseUrl = Deno.env.get('SUPABASE_URL');
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    if (!supabaseUrl || !serviceRoleKey) {
      return jsonResponse({ data: null, error: { message: 'Supabase service role not configured' } }, 500);
    }

    const body = await req.json();
    const table = String(body.table || '');
    const op = String(body.op || 'select');

    if (!ALLOWED_TABLES.has(table)) {
      return jsonResponse({ data: null, error: { message: `Table not allowed: ${table}` } }, 403);
    }

    const supabase = createClient(supabaseUrl, serviceRoleKey);
    // deno-lint-ignore no-explicit-any
    let query: any = supabase.from(table);

    if (op === 'select') {
      query = query.select(body.select || '*', body.selectOptions || undefined);
    } else if (op === 'insert') {
      query = query.insert(body.payload);
      if (body.select) query = query.select(body.select);
    } else if (op === 'update') {
      query = query.update(body.payload);
      if (body.select) query = query.select(body.select);
    } else if (op === 'upsert') {
      query = query.upsert(body.payload, body.upsertOptions || undefined);
      if (body.select) query = query.select(body.select);
    } else if (op === 'delete') {
      query = query.delete();
      if (body.select) query = query.select(body.select);
    } else {
      return jsonResponse({ data: null, error: { message: `Unsupported op: ${op}` } }, 400);
    }

    if (Array.isArray(body.filters)) {
      for (const f of body.filters) {
        if (f && typeof f.column === 'string') {
          if (f.type === 'eq') query = query.eq(f.column, f.value);
          else if (f.type === 'ilike') query = query.ilike(f.column, f.value);
        }
      }
    }

    if (body.order && typeof body.order.column === 'string') {
      query = query.order(body.order.column, { ascending: Boolean(body.order.ascending) });
    }

    if (body.single === 'single') query = query.single();
    else if (body.single === 'maybeSingle') query = query.maybeSingle();

    const { data, error, count } = await query;
    return jsonResponse({ data: data ?? null, error: error ?? null, count: count ?? null }, error ? 400 : 200);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected server error';
    const status = /unauthorized|token|signature|audience|issuer|expired/i.test(msg) ? 401 : 400;
    return jsonResponse({ data: null, error: { message: msg } }, status);
  }
});
