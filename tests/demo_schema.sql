-- RLSGuard demo schema: intentionally vulnerable (Supabase style).
-- Expected: RLS001 x2, RLS002 x2, RLS003 x1, RLS004 x1, RLS005 x1

-- 1) RLS001: table without RLS
CREATE TABLE public.invoices (
    id bigserial PRIMARY KEY,
    user_id uuid NOT NULL,
    amount numeric
);

CREATE TABLE public.audit_logs (
    id bigserial PRIMARY KEY,
    message text
);

-- 2) RLS002: always-true policy for anon (+ ALL => critical)
CREATE TABLE public.profiles (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    bio text
);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "anyone can do anything" ON public.profiles
    FOR ALL TO anon USING (true) WITH CHECK (true);

-- 3) RLS003: UPDATE policy without WITH CHECK
CREATE TABLE public.posts (
    id bigserial PRIMARY KEY,
    owner_id uuid NOT NULL,
    body text
);
ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner updates" ON public.posts
    FOR UPDATE TO authenticated USING (owner_id = (select auth.uid()));

-- 4) RLS004: owner column never compared to auth.uid()
CREATE TABLE public.messages (
    id bigserial PRIMARY KEY,
    user_id uuid NOT NULL,
    content text
);
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
CREATE POLICY "read messages" ON public.messages
    FOR SELECT TO authenticated USING (content IS NOT NULL);

-- Public catalog read with public role (RLS002 high)
CREATE TABLE public.products (id serial PRIMARY KEY, name text);
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
CREATE POLICY "catalog readable" ON public.products FOR SELECT USING (true);

-- 5) RLS005: view without security_invoker
CREATE VIEW public.invoice_totals AS
    SELECT user_id, sum(amount) AS total FROM public.invoices GROUP BY user_id;

-- Safe examples (no findings)
CREATE TABLE public.notes (id bigserial PRIMARY KEY, user_id uuid NOT NULL, body text);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY "own notes" ON public.notes FOR ALL TO authenticated
    USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
CREATE VIEW public.my_notes WITH (security_invoker = true) AS
    SELECT * FROM public.notes;
