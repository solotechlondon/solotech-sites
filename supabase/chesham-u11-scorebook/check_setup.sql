-- Read only. Shows how the scorebook database is set up, with no rows of data.
-- Text in quotes is blanked so that a password written in a function is not shown.
select 'function' as kind, p.proname as name,
       pg_get_function_identity_arguments(p.oid) as args,
       regexp_replace(p.prosrc, '''[^'']*''', '''***''', 'g') as detail
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.proname in ('check_pw','save_state','add_sub','remove_sub')
union all
select 'table', c.table_schema || '.' || c.table_name, '',
       string_agg(c.column_name || ' ' || c.data_type, ', ' order by c.ordinal_position)
from information_schema.columns c
where c.table_schema not in ('pg_catalog','information_schema','auth','storage','realtime','vault','extensions','graphql','graphql_public','supabase_functions','supabase_migrations','net','cron','pgsodium')
group by c.table_schema, c.table_name
order by 1, 2;
