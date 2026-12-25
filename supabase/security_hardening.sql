-- =============================================================================
-- Elegets Electronics - Security Hardening Migration (Idempotent)
-- Run this in Supabase SQL Editor (Project -> SQL Editor -> New Query).
-- Locks down RLS policies, adds CHECK constraints, and exposes narrow
-- SECURITY DEFINER RPCs for public tracking, certificate verification,
-- and email-verified client project portal actions.
-- =============================================================================

-- 0. Safe column additions for Payment Controls & Per-Project Advance %
ALTER TABLE public.payment_settings
  ADD COLUMN IF NOT EXISTS razorpay_test_mode boolean NOT NULL DEFAULT false;

ALTER TABLE public.projects
  ADD COLUMN IF NOT EXISTS advance_percentage numeric(5,2) NOT NULL DEFAULT 30;

ALTER TABLE public.project_payments
  ADD COLUMN IF NOT EXISTS payment_method TEXT,
  ADD COLUMN IF NOT EXISTS remarks TEXT;

-- 1. Table CHECK Constraints (prevent negative balances/amounts & invalid statuses)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'projects_amount_paid_nonneg') THEN
    ALTER TABLE public.projects ADD CONSTRAINT projects_amount_paid_nonneg CHECK (COALESCE(amount_paid, 0) >= 0);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'projects_balance_nonneg') THEN
    ALTER TABLE public.projects ADD CONSTRAINT projects_balance_nonneg CHECK (COALESCE(balance, 0) >= 0);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'project_payments_amount_pos') THEN
    ALTER TABLE public.project_payments ADD CONSTRAINT project_payments_amount_pos CHECK (amount > 0);
  END IF;
END $$;

-- 2. Enable RLS on all application tables
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.project_payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.internship_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bulk_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bulk_catalog_overrides ENABLE ROW LEVEL SECURITY;

-- 3. Drop overly permissive ("USING (true)" / "WITH CHECK (true)") policies
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT schemaname, tablename, policyname
    FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename IN (
        'projects',
        'project_payments',
        'payment_settings',
        'internship_applications',
        'certificates',
        'bulk_orders',
        'bulk_catalog_overrides'
      )
  LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON %I.%I', r.policyname, r.schemaname, r.tablename);
  END LOOP;
END $$;

-- 4. Least-privilege RLS Policies
-- Note: Admin actions and Razorpay verification use SUPABASE_SERVICE_ROLE_KEY
-- inside Supabase Edge Functions (or authenticated Supabase admin role),
-- bypassing anon RLS safely.

-- 4a. projects: anyone can submit a new project request (forced initial state)
CREATE POLICY projects_public_insert ON public.projects
  FOR INSERT
  TO anon, authenticated
  WITH CHECK (
    upper(COALESCE(status, 'CREATED')) = 'CREATED'
    AND COALESCE(amount_paid, 0) = 0
    AND COALESCE(balance, 0) = 0
    AND COALESCE(terms_accepted, false) = false
  );

-- 4b. payment_settings: public read-only so checkout knows which methods are enabled
CREATE POLICY payment_settings_public_read ON public.payment_settings
  FOR SELECT
  TO anon, authenticated
  USING (true);

-- 4c. internship_applications: anyone can submit an internship application
CREATE POLICY internship_apps_public_insert ON public.internship_applications
  FOR INSERT
  TO anon, authenticated
  WITH CHECK (
    COALESCE(status, 'RECEIVED') IN ('RECEIVED', 'PENDING', 'Applied')
  );

-- 4d. bulk_orders: authenticated/B2B users can insert orders with a valid user_uid
CREATE POLICY bulk_orders_public_insert ON public.bulk_orders
  FOR INSERT
  TO anon, authenticated
  WITH CHECK (
    user_uid IS NOT NULL
    AND length(trim(user_uid)) > 0
  );

-- 4e. bulk_catalog_overrides: public read-only for B2B catalog display
CREATE POLICY bulk_catalog_public_read ON public.bulk_catalog_overrides
  FOR SELECT
  TO anon, authenticated
  USING (true);

-- 5. Narrow SECURITY DEFINER RPCs for public pages

-- 5a. Public project tracking (hides PII: email, phone, address, and financials)
CREATE OR REPLACE FUNCTION public.track_project_public(p_id bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row RECORD;
BEGIN
  SELECT id, created_at, selected_project, custom_project_name, custom_project_description,
         platform_type, extra_features, status, admin_notes, college_name, city, state
  INTO v_row
  FROM public.projects
  WHERE id = p_id;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  RETURN to_jsonb(v_row);
END;
$$;

-- 5b. Public internship tracking (hides PII: email, phone, resume_url)
CREATE OR REPLACE FUNCTION public.track_internship_public(p_id bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row RECORD;
BEGIN
  SELECT id, created_at, internship_title, internship_type, interest, college, start_date, end_date, status
  INTO v_row
  FROM public.internship_applications
  WHERE id = p_id;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  RETURN to_jsonb(v_row);
END;
$$;

-- 5c. Public certificate verification by exact Intern ID
CREATE OR REPLACE FUNCTION public.verify_certificate_public(p_intern_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row RECORD;
BEGIN
  IF p_intern_id IS NULL OR length(trim(p_intern_id)) = 0 THEN
    RETURN NULL;
  END IF;

  SELECT intern_id, full_name, course, duration, issue_date, certificate_url
  INTO v_row
  FROM public.certificates
  WHERE upper(trim(intern_id)) = upper(trim(p_intern_id))
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  RETURN jsonb_build_object(
    'intern_id', v_row.intern_id,
    'full_name', v_row.full_name,
    'course', v_row.course,
    'duration', v_row.duration,
    'issue_date', v_row.issue_date,
    'certificate_url', v_row.certificate_url
  );
END;
$$;

-- 5d. Email-verified client project portal lookup
CREATE OR REPLACE FUNCTION public.get_client_project_portal(p_id bigint, p_email text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_proj jsonb;
  v_payments jsonb;
BEGIN
  IF p_id IS NULL OR p_email IS NULL OR length(trim(p_email)) = 0 THEN
    RETURN NULL;
  END IF;

  SELECT to_jsonb(p.*) INTO v_proj
  FROM public.projects p
  WHERE p.id = p_id
    AND lower(trim(p.email)) = lower(trim(p_email));

  IF v_proj IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT COALESCE(jsonb_agg(to_jsonb(pay.*) ORDER BY pay.created_at DESC), '[]'::jsonb)
  INTO v_payments
  FROM public.project_payments pay
  WHERE pay.project_id = p_id;

  RETURN jsonb_build_object(
    'project', v_proj,
    'payments', v_payments
  );
END;
$$;

-- 5e. Email-verified Terms & Conditions acceptance
CREATE OR REPLACE FUNCTION public.accept_client_terms(p_id bigint, p_email text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_updated public.projects%ROWTYPE;
BEGIN
  UPDATE public.projects
  SET
    terms_accepted = true,
    terms_accepted_at = now()
  WHERE id = p_id
    AND lower(trim(email)) = lower(trim(p_email))
  RETURNING * INTO v_updated;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Project not found or email mismatch';
  END IF;

  RETURN to_jsonb(v_updated);
END;
$$;

-- 5f. Email-verified UPI / QR manual payment proof submission (always PENDING_VERIFICATION)
CREATE OR REPLACE FUNCTION public.submit_upi_payment_proof(
  p_id bigint,
  p_email text,
  p_amount numeric,
  p_payment_type text,
  p_reference text,
  p_proof_url text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_exists boolean;
  v_payment public.project_payments%ROWTYPE;
BEGIN
  IF p_amount IS NULL OR p_amount <= 0 THEN
    RAISE EXCEPTION 'Amount must be greater than zero';
  END IF;
  IF p_reference IS NULL OR length(trim(p_reference)) < 4 THEN
    RAISE EXCEPTION 'Valid transaction reference (UTR) is required';
  END IF;

  SELECT EXISTS(
    SELECT 1 FROM public.projects
    WHERE id = p_id AND lower(trim(email)) = lower(trim(p_email))
  ) INTO v_exists;

  IF NOT v_exists THEN
    RAISE EXCEPTION 'Project not found or email mismatch';
  END IF;

  INSERT INTO public.project_payments (
    project_id,
    amount,
    payment_type,
    cashfree_order_id,
    proof_url,
    payment_status
  ) VALUES (
    p_id,
    round(p_amount, 2),
    COALESCE(NULLIF(trim(p_payment_type), ''), 'Partial'),
    trim(p_reference),
    NULLIF(trim(COALESCE(p_proof_url, '')), ''),
    'PENDING_VERIFICATION'
  )
  RETURNING * INTO v_payment;

  RETURN to_jsonb(v_payment);
END;
$$;

-- 5g. Public project request submission (returns only { id } without exposing SELECT on projects)
CREATE OR REPLACE FUNCTION public.submit_project_request(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_id bigint;
BEGIN
  IF p_payload IS NULL OR length(trim(COALESCE(p_payload->>'full_name', ''))) = 0 OR length(trim(COALESCE(p_payload->>'email', ''))) = 0 THEN
    RAISE EXCEPTION 'Full name and email are required';
  END IF;

  INSERT INTO public.projects (
    full_name, email, phone, alternate_phone,
    college_name, degree, department, year_of_study, roll_number,
    address_line, city, state, pincode,
    selected_project, custom_project_name, custom_project_description,
    platform_type, extra_features,
    status, amount, amount_paid, balance, terms_accepted
  ) VALUES (
    trim(p_payload->>'full_name'),
    trim(p_payload->>'email'),
    trim(COALESCE(p_payload->>'phone', '')),
    NULLIF(trim(COALESCE(p_payload->>'alternate_phone', '')), ''),
    trim(COALESCE(p_payload->>'college_name', '')),
    NULLIF(trim(COALESCE(p_payload->>'degree', '')), ''),
    trim(COALESCE(p_payload->>'department', '')),
    NULLIF(trim(COALESCE(p_payload->>'year_of_study', '')), ''),
    NULLIF(trim(COALESCE(p_payload->>'roll_number', '')), ''),
    trim(COALESCE(p_payload->>'address_line', '')),
    trim(COALESCE(p_payload->>'city', '')),
    trim(COALESCE(p_payload->>'state', '')),
    trim(COALESCE(p_payload->>'pincode', '')),
    trim(COALESCE(p_payload->>'selected_project', '')),
    NULLIF(trim(COALESCE(p_payload->>'custom_project_name', '')), ''),
    NULLIF(trim(COALESCE(p_payload->>'custom_project_description', '')), ''),
    COALESCE(NULLIF(trim(COALESCE(p_payload->>'platform_type', '')), ''), 'None'),
    NULLIF(trim(COALESCE(p_payload->>'extra_features', '')), ''),
    'Created',
    'Will get shortly after accepting project',
    0,
    0,
    false
  )
  RETURNING id INTO v_id;

  RETURN jsonb_build_object('id', v_id);
END;
$$;

GRANT EXECUTE ON FUNCTION public.track_project_public(bigint) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.track_internship_public(bigint) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_certificate_public(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_client_project_portal(bigint, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.accept_client_terms(bigint, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.submit_upi_payment_proof(bigint, text, numeric, text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.submit_project_request(jsonb) TO anon, authenticated;
