-- PawMatch: таблицы и правила доступа для Supabase.
-- Выполняется один раз в SQL Editor проекта.

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  login text unique not null,
  name text not null check (char_length(name) between 1 and 40),
  city text not null default '' check (char_length(city) <= 40),
  picture text not null default '' check (char_length(picture) < 200000),
  created_at timestamptz not null default now()
);

create table public.pets (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references public.profiles on delete cascade,
  kind text not null check (kind in ('cat', 'dog')),
  sex text not null check (sex in ('m', 'f')),
  age int not null default 0 check (age between 0 and 30),
  name text not null check (char_length(name) between 1 and 40),
  breed text not null default '' check (char_length(breed) <= 40),
  city text not null default '' check (char_length(city) <= 40),
  about text not null default '' check (char_length(about) <= 400),
  photo text not null check (char_length(photo) < 400000),
  created_at timestamptz not null default now()
);

-- pet_id текстовый: тестовые анкеты живут в коде сайта (c1, d1, gd0...), свои анкеты имеют uuid
create table public.swipes (
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  pet_id text not null,
  liked boolean not null default false,
  seen boolean not null default true,
  primary key (user_id, pet_id)
);

create table public.chats (
  id text primary key,
  pet_id text not null,
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  owner_id uuid references public.profiles on delete cascade,
  created_at timestamptz not null default now()
);

create table public.messages (
  id bigint generated always as identity primary key,
  chat_id text not null references public.chats on delete cascade,
  sender text not null,
  body text not null check (char_length(body) between 1 and 400),
  created_at timestamptz not null default now()
);
create index messages_chat_idx on public.messages (chat_id, id);

create table public.chat_reads (
  chat_id text not null references public.chats on delete cascade,
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  seen_at timestamptz not null default now(),
  primary key (chat_id, user_id)
);

-- Профиль создаётся автоматически при регистрации; логин берётся из служебной почты
create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, login, name)
  values (
    new.id,
    split_part(new.email, '@', 1),
    left(coalesce(nullif(trim(new.raw_user_meta_data ->> 'name'), ''), split_part(new.email, '@', 1)), 40)
  );
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.pets enable row level security;
alter table public.swipes enable row level security;
alter table public.chats enable row level security;
alter table public.messages enable row level security;
alter table public.chat_reads enable row level security;

-- Профили: имена видны всем вошедшим, менять можно только свой
create policy profiles_read on public.profiles for select to authenticated using (true);
create policy profiles_update on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

-- Анкеты: видны всем вошедшим, менять и удалять может только владелец
create policy pets_read on public.pets for select to authenticated using (true);
create policy pets_insert on public.pets for insert to authenticated with check (owner = auth.uid());
create policy pets_update on public.pets for update to authenticated
  using (owner = auth.uid()) with check (owner = auth.uid());
create policy pets_delete on public.pets for delete to authenticated using (owner = auth.uid());

-- Лайки и просмотры: только свои
create policy swipes_own on public.swipes for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

-- Чаты: видят двое участников; создаёт тот, кто лайкнул; владелец анкеты подставляется честно
create policy chats_read on public.chats for select to authenticated
  using (user_id = auth.uid() or owner_id = auth.uid());
create policy chats_insert on public.chats for insert to authenticated with check (
  user_id = auth.uid()
  and id = pet_id || ':' || auth.uid()::text
  and owner_id is not distinct from (select p.owner from public.pets p where p.id::text = pet_id)
);
create policy chats_delete on public.chats for delete to authenticated
  using (user_id = auth.uid() or owner_id = auth.uid());

-- Сообщения: читают и пишут только участники чата.
-- Отправитель 'auto' разрешён только в чатах тестовых анкет (у них нет владельца).
create policy messages_read on public.messages for select to authenticated using (
  exists (select 1 from public.chats c where c.id = chat_id and (c.user_id = auth.uid() or c.owner_id = auth.uid()))
);
create policy messages_insert on public.messages for insert to authenticated with check (
  exists (
    select 1 from public.chats c
    where c.id = chat_id
      and (c.user_id = auth.uid() or c.owner_id = auth.uid())
      and (sender = auth.uid()::text or (sender = 'auto' and c.owner_id is null))
  )
);

-- Отметки о прочтении: только свои
create policy reads_own on public.chat_reads for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
-- PawMatch: админ, блокировки и удаление анкет админом.
-- Выполняется один раз в SQL Editor после schema.sql.

alter table public.profiles
  add column is_admin boolean not null default false,
  add column banned boolean not null default false,
  add column ban_reason text not null default '' check (char_length(ban_reason) <= 300);

-- Пользователь видит у других только имя, логин, город и аватарку,
-- а у себя может менять только имя, город и аватарку. Роль и бан из браузера не меняются.
revoke select, update on public.profiles from authenticated, anon;
grant select (id, login, name, city, picture, created_at) on public.profiles to authenticated;
grant update (name, city, picture) on public.profiles to authenticated;

create function public.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce((select p.is_admin from public.profiles p where p.id = auth.uid()), false)
$$;

create function public.is_banned(uid uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce((select p.banned from public.profiles p where p.id = uid), false)
$$;

-- Свой статус: админ ли я, заблокирован ли и за что
create function public.my_status() returns table (is_admin boolean, banned boolean, ban_reason text)
language sql stable security definer set search_path = '' as $$
  select p.is_admin, p.banned, p.ban_reason from public.profiles p where p.id = auth.uid()
$$;

create function public.admin_list_users()
returns table (id uuid, login text, name text, city text, banned boolean, ban_reason text, is_admin boolean, created_at timestamptz, pets bigint)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  return query
    select p.id, p.login, p.name, p.city, p.banned, p.ban_reason, p.is_admin, p.created_at,
           (select count(*) from public.pets t where t.owner = p.id)
    from public.profiles p
    order by p.created_at;
end $$;

create function public.admin_set_ban(target uuid, ban boolean, reason text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  if target = auth.uid() then raise exception 'cannot ban yourself'; end if;
  if exists (select 1 from public.profiles a where a.id = target and a.is_admin) then raise exception 'cannot ban an admin'; end if;
  update public.profiles p
  set banned = ban,
      ban_reason = case when ban then left(coalesce(reason, ''), 300) else '' end
  where p.id = target;
end $$;

create function public.admin_delete_pet(target uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  delete from public.chats c where c.pet_id = target::text;
  delete from public.pets t where t.id = target;
end $$;

-- Анкеты заблокированных не видны никому, кроме владельца и админа
drop policy pets_read on public.pets;
create policy pets_read on public.pets for select to authenticated
  using (owner = auth.uid() or public.is_admin() or not public.is_banned(owner));

-- Заблокированный не может добавлять анкеты, лайкать и писать
create policy pets_not_banned_ins on public.pets as restrictive for insert to authenticated
  with check (not public.is_banned(auth.uid()));
create policy pets_not_banned_upd on public.pets as restrictive for update to authenticated
  using (not public.is_banned(auth.uid()));
create policy swipes_not_banned on public.swipes as restrictive for insert to authenticated
  with check (not public.is_banned(auth.uid()));
create policy chats_not_banned on public.chats as restrictive for insert to authenticated
  with check (not public.is_banned(auth.uid()));
create policy messages_not_banned on public.messages as restrictive for insert to authenticated
  with check (not public.is_banned(auth.uid()));

-- Админом становится аккаунт с логином kalagan1337
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, login, name, is_admin)
  values (
    new.id,
    split_part(new.email, '@', 1),
    left(coalesce(nullif(trim(new.raw_user_meta_data ->> 'name'), ''), split_part(new.email, '@', 1)), 40),
    split_part(new.email, '@', 1) = 'kalagan1337'
  );
  return new;
end $$;

update public.profiles set is_admin = true where login = 'kalagan1337';

-- VIP: флажок в профиле, виден всем; менять может только админ
alter table public.profiles add column vip boolean not null default false;
grant select (vip) on public.profiles to authenticated;

drop function public.admin_list_users();
create function public.admin_list_users()
returns table (id uuid, login text, name text, city text, banned boolean, ban_reason text, is_admin boolean, vip boolean, created_at timestamptz, pets bigint)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  return query
    select p.id, p.login, p.name, p.city, p.banned, p.ban_reason, p.is_admin, p.vip, p.created_at,
           (select count(*) from public.pets t where t.owner = p.id)
    from public.profiles p
    order by p.created_at;
end $$;

create function public.admin_set_vip(target uuid, value boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.profiles p set vip = value where p.id = target;
end $$;

-- VIP за перевод на карту: срок VIP, настройки (номер карты вводит админ) и заявки «я перевёл»
alter table public.profiles add column vip_until timestamptz;
grant select (vip_until) on public.profiles to authenticated;

create table public.settings (
  key text primary key,
  value text not null default '' check (char_length(value) <= 200)
);
alter table public.settings enable row level security;
create policy settings_read on public.settings for select to authenticated using (true);
create policy settings_admin_ins on public.settings for insert to authenticated with check (public.is_admin());
create policy settings_admin_upd on public.settings for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

create table public.vip_requests (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);
create unique index vip_requests_one_pending on public.vip_requests (user_id) where status = 'pending';
alter table public.vip_requests enable row level security;
create policy vipreq_read on public.vip_requests for select to authenticated
  using (user_id = auth.uid() or public.is_admin());
create policy vipreq_insert on public.vip_requests for insert to authenticated
  with check (user_id = auth.uid() and status = 'pending' and not public.is_banned(auth.uid()));

-- Админ подтверждает или отклоняет заявку; подтверждение даёт VIP на 30 дней (или продлевает)
create function public.admin_resolve_vip(request bigint, approve boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid;
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.vip_requests r
  set status = case when approve then 'approved' else 'rejected' end, resolved_at = now()
  where r.id = request and r.status = 'pending'
  returning r.user_id into uid;
  if uid is not null and approve then
    update public.profiles p
    set vip = true, vip_until = greatest(coalesce(p.vip_until, now()), now()) + interval '30 days'
    where p.id = uid;
  end if;
end $$;

create or replace function public.admin_set_vip(target uuid, value boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.profiles p
  set vip = value, vip_until = case when value then now() + interval '30 days' else null end
  where p.id = target;
end $$;

drop function public.admin_list_users();
create function public.admin_list_users()
returns table (id uuid, login text, name text, city text, banned boolean, ban_reason text, is_admin boolean, vip boolean, vip_until timestamptz, created_at timestamptz, pets bigint)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  return query
    select p.id, p.login, p.name, p.city, p.banned, p.ban_reason, p.is_admin, p.vip, p.vip_until, p.created_at,
           (select count(*) from public.pets t where t.owner = p.id)
    from public.profiles p
    order by p.created_at;
end $$;

-- Два тарифа VIP: на месяц и навсегда. Админ выбирает срок при выдаче
alter table public.vip_requests add column plan text not null default 'month' check (plan in ('month', 'forever'));

drop function public.admin_resolve_vip(bigint, boolean);
create function public.admin_resolve_vip(request bigint, approve boolean, forever boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid;
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.vip_requests r
  set status = case when approve then 'approved' else 'rejected' end, resolved_at = now()
  where r.id = request and r.status = 'pending'
  returning r.user_id into uid;
  if uid is not null and approve then
    update public.profiles p
    set vip_until = case
          when forever or (p.vip and p.vip_until is null) then null
          else greatest(coalesce(p.vip_until, now()), now()) + interval '30 days'
        end,
        vip = true
    where p.id = uid;
  end if;
end $$;

drop function public.admin_set_vip(uuid, boolean);
create function public.admin_set_vip(target uuid, value boolean, forever boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.profiles p
  set vip = value, vip_until = case when value and not forever then now() + interval '30 days' else null end
  where p.id = target;
end $$;
