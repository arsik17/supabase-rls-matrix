-- a restaurant's cash register system, like iiko or r_keeper, talks to the database for two things:
-- the stop list (dishes that ran out) and the kitchen's order statuses. instead of the service role, which
-- skips every policy, it gets a role of its own that can do only that, and only for its restaurant.
-- it calls the api with a jwt signed by the project secret: {"role": "integration", "restaurant_id": "..."}

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'integration') then
    create role integration nologin noinherit;
  end if;
end;
$$;
-- lets the api switch to this role when a jwt asks for it, as it does for authenticated
grant integration to authenticator;

-- the restaurant written into the caller's jwt, null for every other caller
create function private.integration_restaurant() returns uuid
language sql stable security definer set search_path = '' as $$
  select (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'restaurant_id')::uuid
  where nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role' = 'integration';
$$;

revoke all on function private.integration_restaurant() from public;
grant usage on schema private to integration;
grant execute on function private.integration_restaurant() to integration, authenticated;

grant usage on schema public to integration;
grant select on menu_items, orders, order_items to integration;
-- the stop list: a dish is switched off and on, its name and price stay with the restaurant's staff
grant update (is_available) on menu_items to integration;
grant execute on function public.set_order_status(uuid, public.order_status) to integration;

create policy "a register reads the menu of its restaurant" on menu_items
  for select to integration using (restaurant_id = (select private.integration_restaurant()));
create policy "a register keeps the stop list of its restaurant" on menu_items
  for update to integration
  using (restaurant_id = (select private.integration_restaurant()))
  with check (restaurant_id = (select private.integration_restaurant()));
create policy "a register reads the orders of its restaurant" on orders
  for select to integration using (restaurant_id = (select private.integration_restaurant()));
-- the orders policy above filters this subquery to the same restaurant
create policy "a register reads the lines of those orders" on order_items
  for select to integration using (order_id in (select id from public.orders));

-- the kitchen reports the same steps staff make by hand
alter table private.order_transitions drop constraint order_transitions_actor_check;
alter table private.order_transitions add constraint order_transitions_actor_check
  check (actor in ('customer', 'staff', 'admin', 'integration'));
insert into private.order_transitions (actor, from_status, to_status) values
  ('integration', 'new', 'cooking'),
  ('integration', 'cooking', 'ready'),
  ('integration', 'new', 'cancelled'),
  ('integration', 'cooking', 'cancelled'),
  ('integration', 'ready', 'cancelled');

create or replace function public.set_order_status(an_order uuid, new_status public.order_status)
returns public.order_status
language plpgsql security definer set search_path = '' as $$
declare
  the_order public.orders;
  caller text;
begin
  select * into the_order from public.orders where id = an_order for update;
  -- an order the caller cannot see looks the same as one that does not exist
  if not found then
    raise exception 'order not found' using errcode = '42501';
  end if;

  caller := case
    when private.integration_restaurant() = the_order.restaurant_id then 'integration'
    when private.is_admin() then 'admin'
    when the_order.restaurant_id in (select private.my_restaurants()) then 'staff'
    when the_order.customer_id = auth.uid() then 'customer'
  end;
  if caller is null then
    raise exception 'order not found' using errcode = '42501';
  end if;

  if not exists (
    select 1 from private.order_transitions t
    where t.actor = caller and t.from_status = the_order.status and t.to_status = new_status
  ) then
    raise exception '% cannot move an order from % to %', caller, the_order.status, new_status
      using errcode = '22023';
  end if;

  -- the courier is already on the way: the food has left the restaurant
  if new_status = 'cancelled'
     and exists (select 1 from public.deliveries where order_id = an_order and status <> 'assigned') then
    raise exception 'the courier has already picked this order up' using errcode = '22023';
  end if;

  update public.orders set status = new_status where id = an_order;
  return new_status;
end;
$$;
