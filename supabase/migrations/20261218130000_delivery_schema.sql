-- a food delivery backend: customers order, restaurant staff cook, couriers deliver, admins see everything.
-- every table gets its policies here, next to its definition

create type app_role as enum ('customer', 'staff', 'courier', 'admin');
create type order_status as enum ('new', 'cooking', 'ready', 'cancelled', 'delivered');
create type delivery_status as enum ('assigned', 'picked_up', 'delivered');

create table profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  role app_role not null default 'customer',
  full_name text not null default ''
);

create table restaurants (
  id uuid primary key default gen_random_uuid(),
  name text not null
);

-- a staff member can work at several restaurants
create table restaurant_staff (
  restaurant_id uuid not null references restaurants (id) on delete cascade,
  user_id uuid not null references profiles (id) on delete cascade,
  primary key (restaurant_id, user_id)
);

create table menu_items (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references restaurants (id) on delete cascade,
  name text not null,
  price integer not null check (price > 0),
  is_available boolean not null default true
);

create table orders (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references restaurants (id),
  customer_id uuid not null references profiles (id),
  status order_status not null default 'new',
  total integer not null check (total >= 0),
  delivery_address text not null,
  created_at timestamptz not null default now()
);

-- the price is copied at order time, so a later menu change does not touch the order
create table order_items (
  order_id uuid not null references orders (id) on delete cascade,
  menu_item_id uuid not null references menu_items (id),
  quantity integer not null check (quantity between 1 and 50),
  unit_price integer not null check (unit_price > 0),
  primary key (order_id, menu_item_id)
);

create table deliveries (
  order_id uuid primary key references orders (id) on delete cascade,
  courier_id uuid not null references profiles (id),
  status delivery_status not null default 'assigned',
  updated_at timestamptz not null default now()
);

-- what happened to an order and who did it. rows are only added, by triggers and functions
create table order_events (
  id bigint generated always as identity primary key,
  order_id uuid not null references orders (id) on delete cascade,
  actor_id uuid references profiles (id),
  type text not null,
  created_at timestamptz not null default now()
);

create index on restaurant_staff (user_id);
create index on menu_items (restaurant_id);
create index on orders (customer_id);
create index on orders (restaurant_id);
create index on order_items (menu_item_id);
create index on deliveries (courier_id);
create index on order_events (order_id);

alter table profiles enable row level security;
alter table restaurants enable row level security;
alter table restaurant_staff enable row level security;
alter table menu_items enable row level security;
alter table orders enable row level security;
alter table order_items enable row level security;
alter table deliveries enable row level security;
alter table order_events enable row level security;

-- ------------------------------------------------------------------ helpers

-- policies call these. they are security definer so a policy on orders can look at deliveries and back
-- without each table's policies calling the other's forever. the schema is not exposed by the api
create schema private;

create function private.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

create function private.has_role(wanted public.app_role) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = wanted);
$$;

create function private.works_at(restaurant uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.restaurant_staff where restaurant_id = restaurant and user_id = auth.uid()
  );
$$;

create function private.delivers(an_order uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.deliveries where order_id = an_order and courier_id = auth.uid());
$$;

-- who may read an order and everything hanging off it: its customer, the staff of its restaurant,
-- its courier and admins
create function private.can_see_order(an_order uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.orders o
    where o.id = an_order
      and (o.customer_id = auth.uid() or private.works_at(o.restaurant_id) or private.delivers(o.id)
           or private.is_admin())
  );
$$;

-- a staff member cannot read other people's profiles, so the role check runs here
create function private.is_courier(someone uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = someone and role = 'courier');
$$;

create function private.order_is_ready(an_order uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.orders where id = an_order and status = 'ready');
$$;

create function private.restaurant_of(an_order uuid) returns uuid
language sql stable security definer set search_path = '' as $$
  select restaurant_id from public.orders where id = an_order;
$$;

revoke all on schema private from public;
grant usage on schema private to authenticated;
revoke all on all functions in schema private from public;
grant execute on all functions in schema private to authenticated;

-- ------------------------------------------------------------------- grants

-- grants decide which statements and columns a role may use at all, policies decide which rows.
-- supabase grants everything to anon and authenticated by default, so it is taken back first
revoke all on all tables in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

grant select on profiles to authenticated;
-- a user can rename themselves but not change their role
grant update (full_name) on profiles to authenticated;
grant select, insert, update, delete on restaurants, restaurant_staff, menu_items to authenticated;
-- orders are created by place_order, which prices them; a client only moves the status
grant select on orders to authenticated;
grant update (status) on orders to authenticated;
grant select on order_items to authenticated;
-- a courier is assigned with an insert of these two columns, so the status starts at its default, assigned.
-- the steps after it go through advance_delivery
grant select on deliveries to authenticated;
grant insert (order_id, courier_id) on deliveries to authenticated;
grant select on order_events to authenticated;

-- ----------------------------------------------------------------- policies

create policy "a user reads their own profile, an admin reads all" on profiles
  for select to authenticated using (id = auth.uid() or private.is_admin());
create policy "a user edits their own profile" on profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

create policy "anyone signed in reads restaurants" on restaurants
  for select to authenticated using (true);
create policy "admins add restaurants" on restaurants
  for insert to authenticated with check (private.is_admin());
create policy "admins edit restaurants" on restaurants
  for update to authenticated using (private.is_admin()) with check (private.is_admin());
create policy "admins delete restaurants" on restaurants
  for delete to authenticated using (private.is_admin());

create policy "staff see where they work, admins see all" on restaurant_staff
  for select to authenticated using (user_id = auth.uid() or private.is_admin());
create policy "admins hire" on restaurant_staff
  for insert to authenticated with check (private.is_admin());
create policy "admins fire" on restaurant_staff
  for delete to authenticated using (private.is_admin());

create policy "anyone signed in reads available dishes, staff and admins read all" on menu_items
  for select to authenticated
  using (is_available or private.works_at(restaurant_id) or private.is_admin());
create policy "staff add dishes to their restaurant" on menu_items
  for insert to authenticated with check (private.works_at(restaurant_id) or private.is_admin());
-- with check stops a dish from being moved to a restaurant the staff member does not work at
create policy "staff edit dishes of their restaurant" on menu_items
  for update to authenticated
  using (private.works_at(restaurant_id) or private.is_admin())
  with check (private.works_at(restaurant_id) or private.is_admin());
create policy "staff remove dishes of their restaurant" on menu_items
  for delete to authenticated using (private.works_at(restaurant_id) or private.is_admin());

create policy "an order is read by its customer, restaurant, courier and admins" on orders
  for select to authenticated using (private.can_see_order(id));
-- delivered is reached only through advance_delivery, and a cancelled or delivered order is finished:
-- using hides it from the update, so it cannot be brought back
create policy "staff move orders of their restaurant" on orders
  for update to authenticated
  using (private.works_at(restaurant_id) and status in ('new', 'cooking', 'ready'))
  with check (private.works_at(restaurant_id) and status in ('cooking', 'ready', 'cancelled'));
create policy "a customer cancels their order before cooking starts" on orders
  for update to authenticated
  using (customer_id = auth.uid() and status = 'new')
  with check (customer_id = auth.uid() and status = 'cancelled');
create policy "admins change any order" on orders
  for update to authenticated using (private.is_admin()) with check (private.is_admin());

create policy "order lines follow their order" on order_items
  for select to authenticated using (private.can_see_order(order_id));

create policy "a delivery is read by whoever reads its order" on deliveries
  for select to authenticated using (private.can_see_order(order_id));
create policy "staff hand a ready order to a courier" on deliveries
  for insert to authenticated
  with check (
    (private.works_at(private.restaurant_of(order_id)) or private.is_admin())
    and private.is_courier(courier_id)
    and private.order_is_ready(order_id)
  );

create policy "events follow their order" on order_events
  for select to authenticated using (private.can_see_order(order_id));
