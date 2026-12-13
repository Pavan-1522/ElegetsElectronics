// Supabase Edge Function: razorpay-verify
// Server-side Razorpay order creation and HMAC-SHA256 payment verification.
// Required Secrets (supabase secrets set ...):
//   SUPABASE_URL=https://oborglvlgafnglzqczot.supabase.co
//   SUPABASE_SERVICE_ROLE_KEY=<service_role_key>
//   RAZORPAY_KEY_ID=<rzp_live_...>
//   RAZORPAY_KEY_SECRET=<razorpay_secret>

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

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

function parseNumericAmount(val: unknown): number {
  const cleaned = String(val ?? '').replace(/[^0-9.]/g, '');
  const n = parseFloat(cleaned);
  return Number.isFinite(n) && n > 0 ? n : 0;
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
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  try {
    const supabaseUrl = Deno.env.get('SUPABASE_URL');
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    if (!supabaseUrl || !serviceRoleKey) {
      return jsonResponse({ error: 'Supabase server secrets are not configured' }, 500);
    }

    const supabase = createClient(supabaseUrl, serviceRoleKey);
    const { data: paySettings } = await supabase
      .from('payment_settings')
      .select('razorpay_test_mode')
      .eq('id', 1)
      .maybeSingle();

    const isTestMode = Boolean(paySettings?.razorpay_test_mode);
    const rzpKeyId = Deno.env.get(isTestMode ? 'RAZORPAY_TEST_KEY_ID' : 'RAZORPAY_KEY_ID');
    const rzpKeySecret = Deno.env.get(isTestMode ? 'RAZORPAY_TEST_KEY_SECRET' : 'RAZORPAY_KEY_SECRET');

    if (!rzpKeyId || !rzpKeySecret) {
      return jsonResponse({
        error: isTestMode
          ? 'Razorpay Test Mode secrets (RAZORPAY_TEST_KEY_ID / RAZORPAY_TEST_KEY_SECRET) are not configured'
          : 'Razorpay Live Mode secrets are not configured',
      }, 500);
    }
    const body = await req.json();
    const action = String(body.action || '');
    const projectId = Number(body.project_id);
    const email = String(body.email || '').trim().toLowerCase();

    if (!Number.isInteger(projectId) || projectId <= 0 || !email) {
      return jsonResponse({ error: 'Valid project_id and email are required' }, 400);
    }

    const { data: project, error: projErr } = await supabase
      .from('projects')
      .select('id, email, amount, amount_paid, balance, terms_accepted')
      .eq('id', projectId)
      .single();

    if (projErr || !project) {
      return jsonResponse({ error: 'Project not found' }, 404);
    }
    if (String(project.email || '').trim().toLowerCase() !== email) {
      return jsonResponse({ error: 'Email does not match project record' }, 403);
    }
    if (!project.terms_accepted) {
      return jsonResponse({ error: 'Terms and Conditions must be accepted before payment' }, 400);
    }

    const totalAmount = parseNumericAmount(project.amount);
    const paidSoFar = Number(project.amount_paid || 0);
    const remaining = Math.max(0, Number((totalAmount - paidSoFar).toFixed(2)));
    if (totalAmount <= 0 || remaining <= 0) {
      return jsonResponse({ error: 'No payable balance remaining for this project' }, 400);
    }

    const rzpAuth = 'Basic ' + btoa(`${rzpKeyId}:${rzpKeySecret}`);

    if (action === 'create_order') {
      const paymentType = String(body.payment_type || 'ADVANCE').toUpperCase();
      const minAdvance = Math.ceil(totalAmount * 0.30);
      let payableInr = remaining;

      if (paymentType === 'FULL') {
        payableInr = remaining;
      } else if (paymentType === 'ADVANCE') {
        const reqAmt = Number(body.requested_amount || minAdvance);
        const minAllowed = Math.min(minAdvance, remaining);
        payableInr = Math.min(remaining, Math.max(minAllowed, Number.isFinite(reqAmt) ? reqAmt : minAllowed));
      } else {
        const reqAmt = Number(body.requested_amount || 0);
        if (!Number.isFinite(reqAmt) || reqAmt < 1 || reqAmt > remaining) {
          return jsonResponse({ error: `Partial amount must be between 1 and ${remaining}` }, 400);
        }
        if (paidSoFar === 0 && reqAmt < Math.min(minAdvance, remaining)) {
          return jsonResponse({ error: `Initial payment must be at least 30% (${minAdvance})` }, 400);
        }
        payableInr = Number(reqAmt.toFixed(2));
      }

      const amountPaise = Math.round(payableInr * 100);
      const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: rzpAuth,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: amountPaise,
          currency: 'INR',
          receipt: `ELEGETS_PRJ_${projectId}_${Date.now()}`,
          notes: { project_id: String(projectId), payment_type: paymentType },
        }),
      });

      const orderData = await rzpRes.json();
      if (!rzpRes.ok || !orderData.id) {
        return jsonResponse({ error: orderData.error?.description || 'Failed to create Razorpay order' }, 400);
      }

      return jsonResponse({
        order_id: orderData.id,
        amount_inr: payableInr,
        amount_paise: amountPaise,
        currency: 'INR',
        key_id: rzpKeyId,
      });
    }

    if (action === 'verify_payment') {
      const orderId = String(body.razorpay_order_id || '').trim();
      const paymentId = String(body.razorpay_payment_id || '').trim();
      const signature = String(body.razorpay_signature || '').trim();
      const paymentType = String(body.payment_type || 'PARTIAL').toUpperCase();

      if (!orderId || !paymentId || !signature) {
        return jsonResponse({ error: 'Missing Razorpay verification fields' }, 400);
      }

      const expectedSig = await hmacSha256Hex(rzpKeySecret, `${orderId}|${paymentId}`);
      if (!timingSafeEqualHex(expectedSig, signature.toLowerCase())) {
        return jsonResponse({ error: 'Invalid payment signature' }, 403);
      }

      // Fetch authoritative paid amount from Razorpay Orders API
      const orderRes = await fetch(`https://api.razorpay.com/v1/orders/${encodeURIComponent(orderId)}`, {
        headers: { Authorization: rzpAuth },
      });
      const orderData = await orderRes.json();
      if (!orderRes.ok || !orderData.id) {
        return jsonResponse({ error: 'Could not verify order with Razorpay' }, 400);
      }

      const verifiedInr = Number((Number(orderData.amount_paid || orderData.amount || 0) / 100).toFixed(2));
      if (verifiedInr <= 0) {
        return jsonResponse({ error: 'Verified payment amount is zero' }, 400);
      }

      // Prevent duplicate recording on retry
      const { data: existingPay } = await supabase
        .from('project_payments')
        .select('id')
        .eq('cashfree_order_id', paymentId)
        .maybeSingle();

      if (!existingPay) {
        const { error: insErr } = await supabase.from('project_payments').insert([{
          project_id: projectId,
          amount: verifiedInr,
          payment_type: paymentType,
          cashfree_order_id: paymentId,
          payment_status: 'VERIFIED',
        }]);
        if (insErr) {
          return jsonResponse({ error: 'Failed to record payment: ' + insErr.message }, 500);
        }

        const newPaid = Number((paidSoFar + verifiedInr).toFixed(2));
        const newBal = Math.max(0, Number((totalAmount - newPaid).toFixed(2)));
        const { error: updErr } = await supabase
          .from('projects')
          .update({ amount_paid: newPaid, balance: newBal })
          .eq('id', projectId);

        if (updErr) {
          return jsonResponse({ error: 'Payment recorded, but balance update failed: ' + updErr.message }, 500);
        }
      }

      return jsonResponse({ verified: true, amount_inr: verifiedInr, payment_id: paymentId });
    }

    return jsonResponse({ error: 'Unsupported action' }, 400);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected server error';
    return jsonResponse({ error: msg }, 500);
  }
});
