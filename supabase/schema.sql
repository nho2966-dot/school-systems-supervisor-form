-- استمارة زيارة أخصائي الأنظمة المدرسية — مخطط Supabase
-- الصلاحيات مفروضة هنا في قاعدة البيانات (RLS)، لا في الواجهة فقط.
-- المدير يرى الكل، وكل مشرف يرى زياراته فقط، والتعديل/الحذف خلال 5 أيام من أول حفظ.

create extension if not exists pgcrypto;

-- حسابات المستخدمين وأدوارهم
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique,
  full_name text not null default '',
  role text not null default 'supervisor' check (role in ('admin', 'supervisor')),
  is_active boolean not null default false, -- الحسابات الجديدة غير مفعّلة حتى يفعّلها المدير
  created_at timestamptz not null default now()
);

-- البيانات الأساسية المشتركة (المدارس والأخصائيون) المستوردة من Excel
create table if not exists public.reference_records (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('school', 'specialist')),
  external_key text not null,
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (kind, external_key)
);

-- الزيارات: form_data يحمل كل حقول الاستمارة، والنتيجة أعمدة مستقلة للتقارير
create table if not exists public.visits (
  id uuid primary key default gen_random_uuid(),
  supervisor_id uuid not null default auth.uid() references public.profiles (id),
  school_name text not null default '',
  specialist_name text not null default '',
  visit_date date,
  form_data jsonb not null default '{}'::jsonb,
  total_score numeric,
  percentage numeric,
  rating text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists visits_supervisor_idx on public.visits (supervisor_id, created_at desc);
create index if not exists visits_school_idx on public.visits (school_name);

-- هل المستخدم الحالي مدير نشط؟
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin' and is_active
  );
$$;

-- هل المستخدم الحالي مشرف/مدير نشط؟
create or replace function public.is_active_user()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and is_active
  );
$$;

-- منع تغيير مالك الزيارة أو تاريخ أول حفظ، وتحديث updated_at
create or replace function public.guard_visit_update()
returns trigger
language plpgsql
as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.created_at := old.created_at;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update
  before update on public.visits
  for each row execute function public.guard_visit_update();

alter table public.profiles enable row level security;
alter table public.reference_records enable row level security;
alter table public.visits enable row level security;

-- profiles: كل مستخدم يرى ملفه، والمدير يرى الكل ويدير الأدوار
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles
  for select using (id = auth.uid() or public.is_admin());

drop policy if exists profiles_admin_write on public.profiles;
create policy profiles_admin_write on public.profiles
  for all using (public.is_admin()) with check (public.is_admin());

-- reference_records: قراءة لكل مستخدم نشط، والكتابة/الاستيراد للمدير فقط
drop policy if exists reference_select on public.reference_records;
create policy reference_select on public.reference_records
  for select using (public.is_active_user());

drop policy if exists reference_admin_write on public.reference_records;
create policy reference_admin_write on public.reference_records
  for all using (public.is_admin()) with check (public.is_admin());

-- visits: المدير يرى الكل، والمشرف يرى زياراته فقط
drop policy if exists visits_select on public.visits;
create policy visits_select on public.visits
  for select using (
    public.is_admin()
    or (supervisor_id = auth.uid() and public.is_active_user())
  );

-- الإنشاء باسم المستخدم نفسه فقط
drop policy if exists visits_insert on public.visits;
create policy visits_insert on public.visits
  for insert with check (supervisor_id = auth.uid() and public.is_active_user());

-- التعديل: صاحب الزيارة خلال 5 أيام من أول حفظ فقط (المدير لا يتجاوز القفل)
drop policy if exists visits_update on public.visits;
create policy visits_update on public.visits
  for update
  using (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days')
  with check (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days');

-- الحذف: نفس قاعدة الخمسة أيام
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits
  for delete
  using (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days');

-- إنشاء ملف شخصي تلقائيًا عند تسجيل أي مستخدم جديد
-- (دوره مشرف وغير مفعّل افتراضيًا، حتى يفعّله المدير من قسم إدارة المشرفين؛
--  بذلك لا يستطيع من يسجّل بنفسه استخدام النظام)
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, full_name, role, is_active)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', ''), 'supervisor', false)
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- صلاحيات Data API للمستخدمين المسجلين (RLS أعلاه هي التي تحدد ما يراه كل واحد)
grant select, insert, update, delete on public.profiles to authenticated;
grant select, insert, update, delete on public.reference_records to authenticated;
grant select, insert, update, delete on public.visits to authenticated;

-- بعد تسجيل ناصر أول مرة، يُرقّى حسابه إلى مدير بتنفيذ السطر التالي مرة واحدة
-- مع استبدال البريد ببريده الفعلي (لا يُنفذ كما هو):
-- update public.profiles set role = 'admin' where email = 'ADMIN_EMAIL_HERE';
