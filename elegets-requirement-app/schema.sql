create sequence requirement_seq;
create table requirements (
  id bigint generated always as identity primary key,
  req_no text not null unique default
    'ELG-REQ-' || to_char(now() at time zone 'Asia/Kolkata','YYYY') || '-' || lpad(nextval('requirement_seq')::text,5,'0'),
  customer_ref text,
  items jsonb not null,
  status text not null default 'generated',
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);
alter table requirements enable row level security;
create policy "team read" on requirements for select to authenticated using (true);
create policy "team insert" on requirements for insert to authenticated with check (true);
grant select, insert on requirements to authenticated;
grant usage on sequence requirement_seq to authenticated;
