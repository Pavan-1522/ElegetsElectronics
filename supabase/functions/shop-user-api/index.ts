// Supabase Edge Function: shop-user-api
// Verifies any logged-in Firebase user's ID token (project: elegets-ai) and executes
// user-scoped profile, server-priced order, Razorpay verification, and ticket actions.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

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

async function verifyFirebaseUserToken(token: string): Promise<{ uid: string; email: string; name: string }> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT format');

  const header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[1])));

  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= now) throw new Error('Session expired. Please sign in again.');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('Invalid audience');
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new Error('Invalid issuer');
  if (!payload.sub) throw new Error('Missing user subject');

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

  return {
    uid: String(payload.sub),
    email: String(payload.email || ''),
    name: String(payload.name || ''),
  };
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405);

  try {
    const authHeader = req.headers.get('Authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) return jsonResponse({ error: 'Please sign in to continue.' }, 401);

    const user = await verifyFirebaseUserToken(token);
    const supabaseUrl = Deno.env.get('SUPABASE_URL');
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    if (!supabaseUrl || !serviceRoleKey) {
      return jsonResponse({ error: 'Server configuration error' }, 500);
    }

    const supabase = createClient(supabaseUrl, serviceRoleKey);
    const body = await req.json();
    const action = String(body.action || '');

    // 1. Get Profile & Saved Addresses
    if (action === 'get_profile') {
      const { data, error } = await supabase
        .from('shop_profiles')
        .select('*')
        .eq('user_uid', user.uid)
        .maybeSingle();
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ profile: data });
    }

    // 2. Upsert Profile & Saved Addresses
    if (action === 'upsert_profile') {
      const fullName = String(body.full_name || user.name || 'Customer').trim();
      const phone = String(body.phone || '').trim();
      const email = String(body.email || user.email || '').trim();
      const addresses = Array.isArray(body.saved_addresses) ? body.saved_addresses.slice(0, 10) : [];

      const { data, error } = await supabase
        .from('shop_profiles')
        .upsert([{
          user_uid: user.uid,
          full_name: fullName,
          email,
          phone,
          saved_addresses: addresses,
          updated_at: new Date().toISOString(),
        }], { onConflict: 'user_uid' })
        .select('*')
        .single();

      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ profile: data });
    }

    // 3. List Logged-In User's Orders
    if (action === 'list_my_orders') {
      const { data, error } = await supabase
        .from('shop_orders')
        .select('*')
        .eq('user_uid', user.uid)
        .order('created_at', { ascending: false });
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ orders: data || [] });
    }

    // 4. Server-Priced Order Placement (Prevents Price & Discount Tampering)
    if (action === 'place_order') {
      const rawItems = Array.isArray(body.items) ? body.items : [];
      if (rawItems.length === 0) return jsonResponse({ error: 'Cart is empty' }, 400);

      const customerName = String(body.customer_name || '').trim();
      const customerPhone = String(body.customer_phone || '').trim();
      const customerEmail = String(body.customer_email || user.email || '').trim();
      const shippingAddress = body.shipping_address;
      const paymentMethod = String(body.payment_method || '').toUpperCase();
      const offerCode = String(body.offer_code || '').trim().toUpperCase();
      const utrRef = String(body.payment_reference || '').trim();

      if (!customerName || customerPhone.length < 8 || !shippingAddress || !shippingAddress.line1 || !shippingAddress.pincode) {
        return jsonResponse({ error: 'Complete customer name, phone, and shipping address are required.' }, 400);
      }
      if (!['COD', 'RAZORPAY', 'UPI_QR'].includes(paymentMethod)) {
        return jsonResponse({ error: 'Invalid payment method' }, 400);
      }

      // Check store payment settings
      const { data: settings } = await supabase.from('shop_settings').select('*').eq('id', 1).single();
      if (!settings) return jsonResponse({ error: 'Store settings unavailable' }, 500);
      if (paymentMethod === 'COD' && !settings.cod_enabled) return jsonResponse({ error: 'Cash on Delivery is currently disabled.' }, 400);
      if (paymentMethod === 'RAZORPAY' && !settings.razorpay_enabled) return jsonResponse({ error: 'Razorpay is currently disabled.' }, 400);
      if (paymentMethod === 'UPI_QR' && !settings.upi_qr_enabled) return jsonResponse({ error: 'UPI QR payment is currently disabled.' }, 400);
      if (paymentMethod === 'UPI_QR' && utrRef.length < 4) {
        return jsonResponse({ error: 'Please enter a valid UPI Transaction / UTR Reference ID.' }, 400);
      }

      // Fetch authoritative products from DB
      const productIds = rawItems.map((i: { product_id: unknown }) => Number(i.product_id)).filter((id: number) => Number.isInteger(id) && id > 0);
      if (productIds.length === 0) return jsonResponse({ error: 'Invalid cart items' }, 400);

      const { data: dbProducts, error: prodErr } = await supabase
        .from('shop_products')
        .select('*')
        .in('id', productIds)
        .eq('is_active', true);

      if (prodErr || !dbProducts || dbProducts.length === 0) {
        return jsonResponse({ error: 'Selected products are unavailable.' }, 400);
      }

      const prodMap = new Map(dbProducts.map((p) => [p.id, p]));
      const verifiedItems: Array<{ product_id: number; sku: string; name: string; unit_price: number; qty: number; line_total: number; image_url: string | null }> = [];
      let subtotal = 0;

      for (const reqItem of rawItems) {
        const pid = Number(reqItem.product_id);
        const qty = Math.floor(Number(reqItem.qty));
        const prod = prodMap.get(pid);
        if (!prod || !Number.isFinite(qty) || qty < 1 || qty > 500) {
          return jsonResponse({ error: 'Invalid product or quantity in cart.' }, 400);
        }
        if (prod.stock < qty) {
          return jsonResponse({ error: `Insufficient stock for ${prod.name} (Available: ${prod.stock}).` }, 400);
        }
        const unitPrice = Number(prod.price);
        const lineTotal = Number((unitPrice * qty).toFixed(2));
        subtotal = Number((subtotal + lineTotal).toFixed(2));
        verifiedItems.push({
          product_id: prod.id,
          sku: prod.sku,
          name: prod.name,
          unit_price: unitPrice,
          qty,
          line_total: lineTotal,
          image_url: prod.image_url,
        });
      }

      // Validate offer code server-side
      let discountAmount = 0;
      let appliedOffer: string | null = null;
      if (offerCode) {
        const { data: offer } = await supabase
          .from('shop_offers')
          .select('*')
          .eq('code', offerCode)
          .eq('is_active', true)
          .maybeSingle();

        if (!offer) return jsonResponse({ error: `Offer code "${offerCode}" is invalid or inactive.` }, 400);
        if (offer.expires_at && new Date(offer.expires_at).getTime() < Date.now()) {
          return jsonResponse({ error: `Offer code "${offerCode}" has expired.` }, 400);
        }
        if (subtotal < Number(offer.min_order_amount || 0)) {
          return jsonResponse({ error: `Minimum order of ₹${offer.min_order_amount} required for ${offerCode}.` }, 400);
        }
        if (offer.discount_type === 'PERCENT') {
          discountAmount = Number(((subtotal * Number(offer.discount_value)) / 100).toFixed(2));
          if (offer.max_discount !== null && discountAmount > Number(offer.max_discount)) {
            discountAmount = Number(offer.max_discount);
          }
        } else {
          discountAmount = Math.min(subtotal, Number(offer.discount_value));
        }
        appliedOffer = offer.code;
      }

      const afterDiscount = Math.max(0, Number((subtotal - discountAmount).toFixed(2)));
      const shippingFee = afterDiscount >= Number(settings.free_shipping_above || 0) ? 0 : Number(settings.shipping_fee || 0);
      const totalAmount = Number((afterDiscount + shippingFee).toFixed(2));

      const orderNumber = `ELG-${new Date().getFullYear()}-${String(Math.floor(100000 + Math.random() * 900000))}`;
      const paymentStatus = paymentMethod === 'UPI_QR' ? 'PENDING_VERIFICATION' : 'PENDING';

      let rzpPayload: { order_id: string; amount_paise: number; key_id: string } | null = null;
      if (paymentMethod === 'RAZORPAY') {
        const isTest = Boolean(settings.razorpay_test_mode);
        const rzpKeyId = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_ID' : 'RAZORPAY_KEY_ID');
        const rzpKeySecret = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_SECRET' : 'RAZORPAY_KEY_SECRET');
        if (!rzpKeyId || !rzpKeySecret) {
          return jsonResponse({
            error: isTest
              ? 'Razorpay Test Mode secrets (RAZORPAY_TEST_KEY_ID / RAZORPAY_TEST_KEY_SECRET) are not configured.'
              : 'Razorpay Live Mode secrets are not configured.'
          }, 500);
        }
        const amountPaise = Math.round(totalAmount * 100);
        const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
          method: 'POST',
          headers: {
            Authorization: 'Basic ' + btoa(`${rzpKeyId}:${rzpKeySecret}`),
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            amount: amountPaise,
            currency: 'INR',
            receipt: orderNumber,
            notes: { order_number: orderNumber, user_uid: user.uid },
          }),
        });
        const rzpData = await rzpRes.json();
        if (!rzpRes.ok || !rzpData.id) {
          return jsonResponse({ error: rzpData.error?.description || 'Failed to create Razorpay order' }, 400);
        }
        rzpPayload = { order_id: rzpData.id, amount_paise: amountPaise, key_id: rzpKeyId };
      }

      const { data: createdOrder, error: insErr } = await supabase
        .from('shop_orders')
        .insert([{
          order_number: orderNumber,
          user_uid: user.uid,
          customer_name: customerName,
          customer_email: customerEmail,
          customer_phone: customerPhone,
          shipping_address: shippingAddress,
          items: verifiedItems,
          subtotal,
          offer_code: appliedOffer,
          discount_amount: discountAmount,
          shipping_fee: shippingFee,
          total_amount: totalAmount,
          payment_method: paymentMethod,
          payment_status: paymentStatus,
          payment_reference: paymentMethod === 'UPI_QR' ? utrRef : (rzpPayload?.order_id || null),
          order_status: 'PLACED',
        }])
        .select('*')
        .single();

      if (insErr) return jsonResponse({ error: insErr.message }, 400);

      // Decrement stock for purchased items
      for (const item of verifiedItems) {
        const currentStock = Number(prodMap.get(item.product_id)?.stock || 0);
        await supabase
          .from('shop_products')
          .update({ stock: Math.max(0, currentStock - item.qty), updated_at: new Date().toISOString() })
          .eq('id', item.product_id);
      }

      // Optionally save address to profile if requested
      if (body.save_address_to_profile) {
        const { data: prof } = await supabase.from('shop_profiles').select('saved_addresses').eq('user_uid', user.uid).maybeSingle();
        const existingAddrs = Array.isArray(prof?.saved_addresses) ? prof.saved_addresses : [];
        const dup = existingAddrs.some((a: { line1?: string; pincode?: string }) =>
          String(a.line1 || '').toLowerCase() === String(shippingAddress.line1).toLowerCase() &&
          String(a.pincode || '') === String(shippingAddress.pincode)
        );
        if (!dup) {
          await supabase.from('shop_profiles').upsert([{
            user_uid: user.uid,
            full_name: customerName,
            email: customerEmail,
            phone: customerPhone,
            saved_addresses: [shippingAddress, ...existingAddrs].slice(0, 8),
            updated_at: new Date().toISOString(),
          }], { onConflict: 'user_uid' });
        }
      }

      return jsonResponse({ order: createdOrder, razorpay: rzpPayload });
    }

    // 5. Verify Razorpay Payment Signature for Shop Order
    if (action === 'verify_razorpay_order') {
      const orderNumber = String(body.order_number || '').trim();
      const rzpOrderId = String(body.razorpay_order_id || '').trim();
      const rzpPaymentId = String(body.razorpay_payment_id || '').trim();
      const rzpSignature = String(body.razorpay_signature || '').trim();
      const { data: settings } = await supabase.from('shop_settings').select('razorpay_test_mode').eq('id', 1).maybeSingle();
      const isTest = Boolean(settings?.razorpay_test_mode);
      const rzpKeyId = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_ID' : 'RAZORPAY_KEY_ID');
      const rzpKeySecret = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_SECRET' : 'RAZORPAY_KEY_SECRET');

      if (!rzpKeyId || !rzpKeySecret) return jsonResponse({ error: 'Razorpay secrets missing' }, 500);
      if (!orderNumber || !rzpOrderId || !rzpPaymentId || !rzpSignature) {
        return jsonResponse({ error: 'Missing payment verification fields' }, 400);
      }

      const { data: order } = await supabase
        .from('shop_orders')
        .select('*')
        .eq('order_number', orderNumber)
        .eq('user_uid', user.uid)
        .single();

      if (!order) return jsonResponse({ error: 'Order not found' }, 404);

      const expectedSig = await hmacSha256Hex(rzpKeySecret, `${rzpOrderId}|${rzpPaymentId}`);
      if (!timingSafeEqualHex(expectedSig, rzpSignature.toLowerCase())) {
        return jsonResponse({ error: 'Invalid payment signature' }, 403);
      }

      const { data: updated, error: updErr } = await supabase
        .from('shop_orders')
        .update({
          payment_status: 'PAID',
          payment_reference: rzpPaymentId,
          order_status: 'CONFIRMED',
          updated_at: new Date().toISOString(),
        })
        .eq('id', order.id)
        .select('*')
        .single();

      if (updErr) return jsonResponse({ error: updErr.message }, 400);
      return jsonResponse({ verified: true, order: updated });
    }

    // 5b. Retry / Complete Payment for a Pending Order
    if (action === 'retry_razorpay_order') {
      const orderNumber = String(body.order_number || '').trim();
      if (!orderNumber) return jsonResponse({ error: 'order_number is required' }, 400);

      const { data: order } = await supabase
        .from('shop_orders')
        .select('*')
        .eq('order_number', orderNumber)
        .eq('user_uid', user.uid)
        .single();

      if (!order) return jsonResponse({ error: 'Order not found' }, 404);
      if (order.order_status === 'CANCELLED') return jsonResponse({ error: 'Cannot pay for a cancelled order' }, 400);
      if (order.payment_status === 'PAID') return jsonResponse({ error: 'Order is already paid' }, 400);

      const { data: settings } = await supabase.from('shop_settings').select('*').eq('id', 1).single();
      if (!settings || !settings.razorpay_enabled) {
        return jsonResponse({ error: 'Online Razorpay payment is currently disabled by the store.' }, 400);
      }

      const isTest = Boolean(settings.razorpay_test_mode);
      const rzpKeyId = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_ID' : 'RAZORPAY_KEY_ID');
      const rzpKeySecret = Deno.env.get(isTest ? 'RAZORPAY_TEST_KEY_SECRET' : 'RAZORPAY_KEY_SECRET');
      if (!rzpKeyId || !rzpKeySecret) {
        return jsonResponse({ error: 'Razorpay server secrets are not configured.' }, 500);
      }

      const amountPaise = Math.round(Number(order.total_amount) * 100);
      const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: 'Basic ' + btoa(`${rzpKeyId}:${rzpKeySecret}`),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: amountPaise,
          currency: 'INR',
          receipt: `${order.order_number}_RETRY_${Date.now().toString().slice(-4)}`,
          notes: { order_number: order.order_number, user_uid: user.uid },
        }),
      });
      const rzpData = await rzpRes.json();
      if (!rzpRes.ok || !rzpData.id) {
        return jsonResponse({ error: rzpData.error?.description || 'Failed to create Razorpay order' }, 400);
      }

      await supabase
        .from('shop_orders')
        .update({
          payment_method: 'RAZORPAY',
          payment_status: 'PENDING',
          payment_reference: rzpData.id,
          updated_at: new Date().toISOString(),
        })
        .eq('id', order.id);

      return jsonResponse({
        order,
        razorpay: { order_id: rzpData.id, amount_paise: amountPaise, key_id: rzpKeyId },
      });
    }

    // 6. List User Tickets
    if (action === 'list_my_tickets') {
      const { data, error } = await supabase
        .from('shop_tickets')
        .select('*')
        .eq('user_uid', user.uid)
        .order('created_at', { ascending: false });
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ tickets: data || [] });
    }

    // 7. Create Support Complaint / Ticket
    if (action === 'create_ticket') {
      const category = String(body.category || 'General').trim();
      const subject = String(body.subject || '').trim();
      const message = String(body.message || '').trim();
      const orderNumber = String(body.order_number || '').trim() || null;
      const customerName = String(body.customer_name || user.name || 'Customer').trim();

      if (subject.length < 3 || message.length < 10) {
        return jsonResponse({ error: 'Please provide a clear subject and detailed description (min 10 chars).' }, 400);
      }

      const ticketNumber = `TKT-${String(Math.floor(100000 + Math.random() * 900000))}`;
      const { data, error } = await supabase
        .from('shop_tickets')
        .insert([{
          ticket_number: ticketNumber,
          user_uid: user.uid,
          order_number: orderNumber,
          customer_name: customerName,
          customer_email: user.email,
          category,
          subject,
          message,
          status: 'OPEN',
        }])
        .select('*')
        .single();

      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ ticket: data });
    }

    // 8. List Logged-In User's Custom Project Requests (matched by verified Firebase email)
    if (action === 'list_my_projects') {
      if (!user.email) return jsonResponse({ projects: [] });
      const { data, error } = await supabase
        .from('projects')
        .select('id, created_at, selected_project, custom_project_name, custom_project_description, platform_type, extra_features, status, amount, amount_paid, balance, admin_notes, shipping_status, shipping_carrier, shipping_tracking_id, working_video_url, terms_accepted')
        .ilike('email', user.email.trim())
        .order('created_at', { ascending: false });
      if (error) return jsonResponse({ error: error.message }, 400);
      return jsonResponse({ projects: data || [] });
    }

    return jsonResponse({ error: `Unsupported action: ${action}` }, 400);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected error';
    const status = /sign in|expired|token|signature|audience|issuer/i.test(msg) ? 401 : 400;
    return jsonResponse({ error: msg }, status);
  }
});
