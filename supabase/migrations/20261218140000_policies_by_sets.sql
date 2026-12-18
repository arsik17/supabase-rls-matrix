-- the first policies asked a function about every row: "can this user see this order?". on 10 000 orders that
-- ran the function 10 000 times, 619 ms for a staff member to count their orders (scripts/bench_policies.sql).
-- now a policy asks once per query for a set, like "the restaurants I work at", and postgres compares rows
-- with it. a function call wrapped in (select ...) does not depend on the row, so postgres runs it once

create function private.my_restaurants() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select restaurant_id from public.restaurant_staff where user_id = auth.uid();
$$;

create function private.my_deliveries() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select order_id from public.deliveries where courier_id = auth.uid();
$$;

-- every order the caller may read, for the tables that hang off orders
create function private.visible_orders() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select id from public.orders
  where customer_id = auth.uid()
     or restaurant_id in (select private.my_restaurants())
     or id in (select private.my_deliveries())
     or private.is_admin();
$$;

revoke all on function private.my_restaurants(), private.my_deliveries(), private.visible_orders() from public;
grant execute on function private.my_restaurants(), private.my_deliveries(), private.visible_orders()
  to authenticated;

drop policy "a user reads their own profile, an admin reads all" on profiles;
create policy "a user reads their own profile, an admin reads all" on profiles
  for select to authenticated using (id = (select auth.uid()) or (select private.is_admin()));
drop policy "a user edits their own profile" on profiles;
create policy "a user edits their own profile" on profiles
  for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));

drop policy "admins add restaurants" on restaurants;
create policy "admins add restaurants" on restaurants
  for insert to authenticated with check ((select private.is_admin()));
drop policy "admins edit restaurants" on restaurants;
create policy "admins edit restaurants" on restaurants
  for update to authenticated using ((select private.is_admin())) with check ((select private.is_admin()));
drop policy "admins delete restaurants" on restaurants;
create policy "admins delete restaurants" on restaurants
  for delete to authenticated using ((select private.is_admin()));

drop policy "staff see where they work, admins see all" on restaurant_staff;
create policy "staff see where they work, admins see all" on restaurant_staff
  for select to authenticated using (user_id = (select auth.uid()) or (select private.is_admin()));
drop policy "admins hire" on restaurant_staff;
create policy "admins hire" on restaurant_staff
  for insert to authenticated with check ((select private.is_admin()));
drop policy "admins fire" on restaurant_staff;
create policy "admins fire" on restaurant_staff
  for delete to authenticated using ((select private.is_admin()));

drop policy "anyone signed in reads available dishes, staff and admins read all" on menu_items;
create policy "anyone signed in reads available dishes, staff and admins read all" on menu_items
  for select to authenticated
  using (is_available or restaurant_id in (select private.my_restaurants()) or (select private.is_admin()));
drop policy "staff add dishes to their restaurant" on menu_items;
create policy "staff add dishes to their restaurant" on menu_items
  for insert to authenticated
  with check (restaurant_id in (select private.my_restaurants()) or (select private.is_admin()));
drop policy "staff edit dishes of their restaurant" on menu_items;
create policy "staff edit dishes of their restaurant" on menu_items
  for update to authenticated
  using (restaurant_id in (select private.my_restaurants()) or (select private.is_admin()))
  with check (restaurant_id in (select private.my_restaurants()) or (select private.is_admin()));
drop policy "staff remove dishes of their restaurant" on menu_items;
create policy "staff remove dishes of their restaurant" on menu_items
  for delete to authenticated
  using (restaurant_id in (select private.my_restaurants()) or (select private.is_admin()));

drop policy "an order is read by its customer, restaurant, courier and admins" on orders;
create policy "an order is read by its customer, restaurant, courier and admins" on orders
  for select to authenticated
  using (
    customer_id = (select auth.uid())
    or restaurant_id in (select private.my_restaurants())
    or id in (select private.my_deliveries())
    or (select private.is_admin())
  );
drop policy "staff move orders of their restaurant" on orders;
create policy "staff move orders of their restaurant" on orders
  for update to authenticated
  using (restaurant_id in (select private.my_restaurants()) and status in ('new', 'cooking', 'ready'))
  with check (restaurant_id in (select private.my_restaurants()) and status in ('cooking', 'ready', 'cancelled'));
drop policy "a customer cancels their order before cooking starts" on orders;
create policy "a customer cancels their order before cooking starts" on orders
  for update to authenticated
  using (customer_id = (select auth.uid()) and status = 'new')
  with check (customer_id = (select auth.uid()) and status = 'cancelled');
drop policy "admins change any order" on orders;
create policy "admins change any order" on orders
  for update to authenticated using ((select private.is_admin())) with check ((select private.is_admin()));

drop policy "order lines follow their order" on order_items;
create policy "order lines follow their order" on order_items
  for select to authenticated using (order_id in (select private.visible_orders()));

drop policy "a delivery is read by whoever reads its order" on deliveries;
create policy "a delivery is read by whoever reads its order" on deliveries
  for select to authenticated using (order_id in (select private.visible_orders()));

drop policy "events follow their order" on order_events;
create policy "events follow their order" on order_events
  for select to authenticated using (order_id in (select private.visible_orders()));

-- no policy asks about one row any more
drop function private.can_see_order(uuid);
drop function private.delivers(uuid);
