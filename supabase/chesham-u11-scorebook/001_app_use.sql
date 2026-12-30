-- App use stats for the Chesham U11 Scorebook admin screen.
-- Safe to run more than once. Changes no existing table or function.
-- Relies on the existing public.check_pw(pw).
begin;

create schema if not exists app_private;
revoke all on schema app_private from public, anon, authenticated;

-- One row per browser or Home Screen app. The device id is stored hashed,
-- because the lifts feature uses the raw id to prove who owns a lift.
create table if not exists app_private.devices (
  device          text primary key,
  platform        text not null default 'other',
  first_seen      timestamptz not null default now(),
  last_seen       timestamptz not null default now(),
  opens           integer not null default 1,
  home_first_seen timestamptz,
  home_last_seen  timestamptz,
  alerts          boolean not null default false
);
create index if not exists devices_last_seen_idx on app_private.devices (last_seen desc);
create index if not exists devices_first_seen_idx on app_private.devices (first_seen);

create table if not exists app_private.admin_logins (
  id       bigint generated always as identity primary key,
  at       timestamptz not null default now(),
  name     text not null default '',
  platform text not null default 'other'
);
create index if not exists admin_logins_at_idx on app_private.admin_logins (at desc);

alter table app_private.devices enable row level security;
alter table app_private.admin_logins enable row level security;
revoke all on all tables in schema app_private from public, anon, authenticated;

create or replace function app_private.clean_platform(p text) returns text
language sql immutable set search_path = '' as
$$ select case when p in ('iphone','ipad','android') then p else 'other' end $$;

-- Called by every visitor when the app opens or comes back to the front.
create or replace function public.record_visit(p_device text, p_platform text, p_home boolean, p_alerts boolean)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
  d text;
  t timestamptz := now();
begin
  if p_device is null or length(p_device) not between 8 and 80 then return false; end if;
  d := encode(sha256(convert_to(p_device, 'UTF8')), 'hex');
  update app_private.devices set
    platform        = app_private.clean_platform(p_platform),
    opens           = opens + case when last_seen < t - interval '30 minutes' then 1 else 0 end,
    last_seen       = t,
    home_first_seen = case when p_home then coalesce(home_first_seen, t) else home_first_seen end,
    home_last_seen  = case when p_home then t else home_last_seen end,
    alerts          = coalesce(p_alerts, false)
  where device = d;
  if found then return true; end if;
  -- This function is public, so cap how many new rows a day it can create.
  if (select count(*) from app_private.devices where first_seen > t - interval '1 day') >= 500 then return false; end if;
  insert into app_private.devices (device, platform, home_first_seen, home_last_seen, alerts)
  values (d, app_private.clean_platform(p_platform), case when p_home then t end, case when p_home then t end, coalesce(p_alerts, false))
  on conflict (device) do nothing;
  return true;
end $$;

-- Called after someone types the admin password and it is accepted.
create or replace function public.record_admin_login(pw text, p_name text, p_platform text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if public.check_pw(pw) is not true then return false; end if;
  insert into app_private.admin_logins (name, platform)
  values (left(btrim(coalesce(p_name, '')), 30), app_private.clean_platform(p_platform));
  return true;
end $$;

-- Returns null for a wrong password.
create or replace function public.admin_stats(pw text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  t timestamptz := now();
begin
  if public.check_pw(pw) is not true then return null; end if;
  return (
    select jsonb_build_object(
      'since',     min(first_seen),
      'today',     count(*) filter (where (last_seen at time zone 'Europe/London')::date = (t at time zone 'Europe/London')::date),
      'd7',        count(*) filter (where last_seen > t - interval '7 days'),
      'd30',       count(*) filter (where last_seen > t - interval '30 days'),
      'home',      count(*) filter (where home_first_seen is not null),
      'home30',    count(*) filter (where home_last_seen > t - interval '30 days'),
      'alerts30',  count(*) filter (where alerts and last_seen > t - interval '30 days'),
      'can_change_pw', to_regprocedure('public.change_pw(text,text)') is not null)
    from app_private.devices)
  || jsonb_build_object(
    'logins', coalesce((select jsonb_agg(jsonb_build_object('at', x.at, 'name', x.name, 'platform', x.platform) order by x.at desc)
                from (select * from app_private.admin_logins order by at desc limit 20) x), '[]'::jsonb),
    'devices', coalesce((select jsonb_agg(jsonb_build_object('last', x.last_seen, 'platform', x.platform, 'opens', x.opens,
                  'home', x.home_first_seen is not null, 'alerts', x.alerts) order by x.last_seen desc)
                from (select * from app_private.devices order by last_seen desc limit 30) x), '[]'::jsonb));
end $$;

revoke all on function app_private.clean_platform(text) from public;
revoke all on function public.record_visit(text, text, boolean, boolean) from public;
revoke all on function public.record_admin_login(text, text, text) from public;
revoke all on function public.admin_stats(text) from public;
grant execute on function public.record_visit(text, text, boolean, boolean) to anon, authenticated;
grant execute on function public.record_admin_login(text, text, text) to anon, authenticated;
grant execute on function public.admin_stats(text) to anon, authenticated;

notify pgrst, 'reload schema';
commit;
