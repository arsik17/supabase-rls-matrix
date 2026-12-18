-- rules about the schema itself, checked by looking at the catalog. they cover tables added later too:
-- a new table without row level security fails here before anyone forgets to write its policies
begin;
create extension if not exists pgtap with schema extensions;

select plan(24);

select is_empty(
  $$ select tablename from pg_tables where schemaname = 'public' and not rowsecurity $$,
  'every table in public has row level security'
);

select is_empty(
  $$ select table_name from information_schema.role_table_grants
     where grantee = 'anon' and table_schema = 'public' $$,
  'anon has no grants on any table'
);

select is_empty(
  $$ select policyname from pg_policies
     where schemaname = 'public' and (roles @> array['public']::name[] or roles @> array['anon']::name[]) $$,
  'no policy applies to anon or to every role'
);

select is_empty(
  $$ select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'private' and p.prokind = 'f'
       and (p.proconfig is null
            or not exists (select 1 from unnest(p.proconfig) c where c like 'search_path=%')) $$,
  'every private function has a fixed search_path'
);

-- the helpers a policy calls must read tables past row level security, or policies would call each other
select is_empty(
  $$ select distinct called[1] from pg_policies,
       regexp_matches(coalesce(qual, '') || ' ' || coalesce(with_check, ''), 'private\.(\w+)\(', 'g') as called
     where not exists (
       select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
       where n.nspname = 'private' and p.proname = called[1] and p.prosecdef
     ) $$,
  'every helper a policy calls is security definer'
);

select ok(
  not has_function_privilege('anon', 'public.place_order(uuid, jsonb, text, uuid)', 'execute'),
  'anon cannot place an order'
);
select ok(
  not has_function_privilege('anon', 'public.advance_delivery(uuid)', 'execute'),
  'anon cannot move a delivery'
);
select ok(
  has_function_privilege('authenticated', 'public.place_order(uuid, jsonb, text, uuid)', 'execute'),
  'a signed in user can call place_order'
);

select ok(
  not has_column_privilege('authenticated', 'public.profiles', 'role', 'update'),
  'nobody changes their role through the api'
);
select ok(
  has_column_privilege('authenticated', 'public.profiles', 'full_name', 'update'),
  'a user can change their name'
);

select ok(
  not has_table_privilege('authenticated', 'public.orders', 'insert'),
  'orders are not inserted directly: place_order prices them'
);
select ok(
  not has_column_privilege('authenticated', 'public.orders', 'total', 'update'),
  'nobody changes an order total through the api'
);
select ok(
  not has_table_privilege('authenticated', 'public.orders', 'update'),
  'an order is not updated directly: set_order_status checks every step'
);
select ok(
  not has_function_privilege('anon', 'public.set_order_status(uuid, public.order_status)', 'execute'),
  'anon cannot change an order status'
);
select ok(
  not has_table_privilege('authenticated', 'public.order_items', 'insert'),
  'order lines are not inserted directly'
);
select ok(
  not has_table_privilege('authenticated', 'public.deliveries', 'update'),
  'a delivery is not updated directly: advance_delivery takes it one step'
);
select ok(
  not has_table_privilege('authenticated', 'public.order_events', 'update')
    and not has_table_privilege('authenticated', 'public.order_events', 'delete'),
  'the event log cannot be changed or deleted'
);
select ok(
  not has_table_privilege('authenticated', 'public.order_events', 'insert'),
  'events are written by triggers and functions only'
);

select ok(
  not has_table_privilege('authenticated', 'private.order_transitions', 'insert')
    and not has_table_privilege('authenticated', 'private.order_transitions', 'select'),
  'nobody reads or adds allowed status steps through the api'
);

select ok(
  not has_table_privilege('integration', 'public.profiles', 'select')
    and not has_table_privilege('integration', 'public.deliveries', 'select')
    and not has_table_privilege('integration', 'public.order_events', 'select')
    and not has_table_privilege('integration', 'public.restaurant_staff', 'select'),
  'a cash register reads no people, deliveries, events or staff'
);
select ok(
  has_column_privilege('integration', 'public.menu_items', 'is_available', 'update')
    and not has_column_privilege('integration', 'public.menu_items', 'price', 'update')
    and not has_table_privilege('integration', 'public.menu_items', 'insert')
    and not has_table_privilege('integration', 'public.menu_items', 'delete'),
  'a cash register only switches dishes on and off'
);
select ok(
  not has_function_privilege('integration', 'public.place_order(uuid, jsonb, text, uuid)', 'execute')
    and not has_function_privilege('integration', 'public.advance_delivery(uuid)', 'execute'),
  'a cash register neither orders nor delivers'
);

select ok(
  not has_table_privilege('authenticated', 'public.audit_log', 'insert')
    and not has_table_privilege('authenticated', 'public.audit_log', 'update')
    and not has_table_privilege('authenticated', 'public.audit_log', 'delete')
    and not has_table_privilege('integration', 'public.audit_log', 'select'),
  'the audit log is written by triggers only and read by nobody but admins'
);

select ok(
  not has_column_privilege('authenticated', 'public.orders', 'delivery_address', 'select')
    and not has_column_privilege('integration', 'public.orders', 'delivery_address', 'select'),
  'the delivery address is read only through delivery_address()'
);

select * from finish();
rollback;
