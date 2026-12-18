-- what every role can read and write, row by row. two rules:
--
-- 1. no count is written into a test. expected values are computed from the same tables with owner rights
--    before anyone is impersonated, so a test checks the policy, not today's fixtures
-- 2. writes are tested as much as reads, and a denial is checked by its real shape:
--    a row hidden by `using` makes an update affect 0 rows (is_empty), while a row stopped by
--    `with check` or a missing grant raises 42501 (throws_ok)
begin;
create extension if not exists pgtap with schema extensions;

select plan(126);

-- act as a signed in user the way the api does: the user id in the jwt claims, the authenticated role
create schema tests;
create function tests.act_as(who uuid) returns void language plpgsql as $$
begin
  perform set_config('request.jwt.claims', json_build_object('sub', who, 'role', 'authenticated')::text, true);
  perform set_config('role', 'authenticated', true);
end;
$$;
-- act as a restaurant's cash register: the integration role with its restaurant in the claims
create function tests.act_as_register(restaurant uuid) returns void language plpgsql as $$
begin
  perform set_config('request.jwt.claims',
    json_build_object('role', 'integration', 'restaurant_id', restaurant)::text, true);
  perform set_config('role', 'integration', true);
end;
$$;
grant usage on schema tests to authenticated;
grant execute on function tests.act_as(uuid) to authenticated;

-- ----------------------------------------------------------------- fixtures
-- ids end in a letter for the role: a admin, b staff, c courier, d customer, e a customer with nothing

insert into auth.users (id, email) values
  ('00000000-0000-0000-0000-0000000000a1', 'admin@test.local'),
  ('00000000-0000-0000-0000-0000000000b1', 'staff1@test.local'),
  ('00000000-0000-0000-0000-0000000000b2', 'staff2@test.local'),
  ('00000000-0000-0000-0000-0000000000c1', 'courier1@test.local'),
  ('00000000-0000-0000-0000-0000000000c2', 'courier2@test.local'),
  ('00000000-0000-0000-0000-0000000000d1', 'customer1@test.local'),
  ('00000000-0000-0000-0000-0000000000d2', 'customer2@test.local'),
  ('00000000-0000-0000-0000-0000000000e1', 'stranger@test.local');

insert into profiles (id, role, full_name) values
  ('00000000-0000-0000-0000-0000000000a1', 'admin', 'Admin'),
  ('00000000-0000-0000-0000-0000000000b1', 'staff', 'Staff One'),
  ('00000000-0000-0000-0000-0000000000b2', 'staff', 'Staff Two'),
  ('00000000-0000-0000-0000-0000000000c1', 'courier', 'Courier One'),
  ('00000000-0000-0000-0000-0000000000c2', 'courier', 'Courier Two'),
  ('00000000-0000-0000-0000-0000000000d1', 'customer', 'Customer One'),
  ('00000000-0000-0000-0000-0000000000d2', 'customer', 'Customer Two'),
  ('00000000-0000-0000-0000-0000000000e1', 'customer', 'Stranger');

insert into restaurants (id, name) values
  ('00000000-0000-0000-0000-0000000000f1', 'Restaurant One'),
  ('00000000-0000-0000-0000-0000000000f2', 'Restaurant Two');

insert into restaurant_staff (restaurant_id, user_id) values
  ('00000000-0000-0000-0000-0000000000f1', '00000000-0000-0000-0000-0000000000b1'),
  ('00000000-0000-0000-0000-0000000000f2', '00000000-0000-0000-0000-0000000000b2');

insert into menu_items (id, restaurant_id, name, price, is_available) values
  ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-0000000000f1', 'Плов', 2000, true),
  ('00000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-0000000000f1', 'Манты', 1800, false),
  ('00000000-0000-0000-0000-000000000013', '00000000-0000-0000-0000-0000000000f2', 'Лагман', 1500, true);

-- 101 ready with a courier, 102 new at the other restaurant, 103 new to cancel, 104 ready for a courier,
-- 105 cooking at the other restaurant, 106 ready for a wrong assignment, 107 ready at the other restaurant,
-- 108 new for the cash register
insert into orders (id, restaurant_id, customer_id, status, total, delivery_address) values
  ('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-0000000000f1',
   '00000000-0000-0000-0000-0000000000d1', 'ready', 4000, 'Абая 10'),
  ('00000000-0000-0000-0000-000000000102', '00000000-0000-0000-0000-0000000000f2',
   '00000000-0000-0000-0000-0000000000d2', 'new', 1500, 'Сатпаева 5'),
  ('00000000-0000-0000-0000-000000000103', '00000000-0000-0000-0000-0000000000f1',
   '00000000-0000-0000-0000-0000000000d1', 'new', 2000, 'Абая 10'),
  ('00000000-0000-0000-0000-000000000104', '00000000-0000-0000-0000-0000000000f1',
   '00000000-0000-0000-0000-0000000000d2', 'ready', 2000, 'Сатпаева 5'),
  ('00000000-0000-0000-0000-000000000105', '00000000-0000-0000-0000-0000000000f2',
   '00000000-0000-0000-0000-0000000000d1', 'cooking', 1500, 'Абая 10'),
  ('00000000-0000-0000-0000-000000000106', '00000000-0000-0000-0000-0000000000f1',
   '00000000-0000-0000-0000-0000000000d2', 'ready', 2000, 'Сатпаева 5'),
  ('00000000-0000-0000-0000-000000000107', '00000000-0000-0000-0000-0000000000f2',
   '00000000-0000-0000-0000-0000000000d2', 'ready', 1500, 'Сатпаева 5'),
  ('00000000-0000-0000-0000-000000000108', '00000000-0000-0000-0000-0000000000f1',
   '00000000-0000-0000-0000-0000000000d2', 'new', 2000, 'Сатпаева 5');

insert into order_items (order_id, menu_item_id, quantity, unit_price) values
  ('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-000000000011', 2, 2000),
  ('00000000-0000-0000-0000-000000000102', '00000000-0000-0000-0000-000000000013', 1, 1500);

insert into deliveries (order_id, courier_id) values
  ('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-0000000000c1');

-- ground truth, computed before anyone is impersonated
create temporary table expected as
select
  (select count(*)::int from orders where customer_id = '00000000-0000-0000-0000-0000000000d1') as customer1_orders,
  (select count(*)::int from deliveries d join orders o on o.id = d.order_id
     where o.customer_id = '00000000-0000-0000-0000-0000000000d1') as customer1_deliveries,
  (select count(*)::int from order_items where order_id = '00000000-0000-0000-0000-000000000101') as order101_lines,
  (select count(*)::int from menu_items where is_available) as available_dishes,
  (select count(*)::int from menu_items
     where is_available or restaurant_id = '00000000-0000-0000-0000-0000000000f1') as staff1_dishes,
  (select count(*)::int from orders where restaurant_id = '00000000-0000-0000-0000-0000000000f1') as staff1_orders,
  (select count(*)::int from orders where restaurant_id = '00000000-0000-0000-0000-0000000000f2') as staff2_orders,
  (select count(*)::int from deliveries where courier_id = '00000000-0000-0000-0000-0000000000c1') as courier1_orders,
  (select price from menu_items where id = '00000000-0000-0000-0000-000000000011') as plov_price,
  (select count(*)::int from profiles) as all_profiles,
  0 as all_orders,
  0 as register_dishes,
  0 as register_orders;

-- the id of an order placed by a customer during the tests
create temporary table placed (id uuid);
grant select on expected to authenticated, integration;
-- the test runs pgtap while acting as the register; in production this role sees no extensions
grant usage on schema extensions, tests to integration;
grant select, insert on placed to authenticated;

-- --------------------------------------------------------------------- anon

set local role anon;
select throws_ok($$ select * from orders $$, '42501', null, 'anon cannot read orders');
select throws_ok($$ select * from menu_items $$, '42501', null, 'anon cannot read the menu');
select throws_ok(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1', '[]', 'x', gen_random_uuid()) $$,
  '42501', null, 'anon cannot place an order'
);
reset role;

-- ----------------------------------------------------------------- customer

select tests.act_as('00000000-0000-0000-0000-0000000000d1');

select results_eq($$ select count(*)::int from orders $$, $$ select customer1_orders from expected $$,
  'a customer reads all of their orders');
select is_empty($$ select id from orders where customer_id <> auth.uid() $$,
  'a customer reads no one else''s orders');
select results_eq($$ select count(*)::int from order_items where order_id = '00000000-0000-0000-0000-000000000101' $$,
  $$ select order101_lines from expected $$, 'a customer reads the lines of their order');
select is_empty($$ select order_id from order_items where order_id = '00000000-0000-0000-0000-000000000102' $$,
  'a customer reads no lines of another customer''s order');
select results_eq($$ select count(*)::int from deliveries $$, $$ select customer1_deliveries from expected $$,
  'a customer reads the delivery of their order');
select results_eq($$ select count(*)::int from menu_items $$, $$ select available_dishes from expected $$,
  'a customer reads the available dishes');
select is_empty($$ select id from menu_items where not is_available $$,
  'a customer does not see dishes that are off the menu');
select results_eq($$ select count(*)::int from profiles $$, $$ select 1 $$,
  'a customer reads only their own profile');

select lives_ok($$ update profiles set full_name = 'Новое имя' where id = auth.uid() $$,
  'a customer renames themselves');
select throws_ok($$ update profiles set role = 'admin' where id = auth.uid() $$, '42501', null,
  'a customer cannot make themselves an admin');

select throws_ok(
  $$ insert into orders (restaurant_id, customer_id, total, delivery_address)
     values ('00000000-0000-0000-0000-0000000000f1', auth.uid(), 1, 'x') $$,
  '42501', null, 'a customer cannot insert an order with a price of their choice');
select lives_ok(
  $$ insert into placed select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000011", "quantity": 3}]', 'Абая 10',
       '00000000-0000-0000-0000-00000000aaaa') $$,
  'a customer places an order through place_order');
select results_eq(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000011", "quantity": 3}]', 'Абая 10',
       '00000000-0000-0000-0000-00000000aaaa') $$,
  $$ select id from placed $$, 'sending the same order again gives back the first one');
select results_eq($$ select count(*)::int from orders $$, $$ select customer1_orders + 1 from expected $$,
  'and does not make a second order');
select throws_ok(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000011", "quantity": 5}]', 'Абая 10',
       '00000000-0000-0000-0000-00000000aaaa') $$,
  '22023', null, 'the same key with other dishes is refused, not answered with the old order');
select throws_ok(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000011", "quantity": 1}]', 'Абая 10', null) $$,
  '22023', null, 'an order without an idempotency key is refused');
select results_eq($$ select total from orders where id = (select id from placed) $$,
  $$ select plov_price * 3 from expected $$, 'place_order takes the price from the menu');
select results_eq($$ select type, actor_role from order_events where order_id = (select id from placed) $$,
  $$ values ('placed', 'customer') $$, 'placing an order is recorded with the customer as its author');
select throws_ok(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000012", "quantity": 1}]', 'x', gen_random_uuid()) $$,
  '22023', null, 'a dish that is off the menu cannot be ordered');
select throws_ok(
  $$ select public.place_order('00000000-0000-0000-0000-0000000000f1',
       '[{"menu_item_id": "00000000-0000-0000-0000-000000000013", "quantity": 1}]', 'x', gen_random_uuid()) $$,
  '22023', null, 'a dish of another restaurant cannot be ordered');
select throws_ok($$ select public.place_order('00000000-0000-0000-0000-0000000000f1', '[]', 'x', gen_random_uuid()) $$,
  '22023', null, 'an order without dishes is refused');

select lives_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000103', 'cancelled') $$,
  'a customer cancels their new order');
select results_eq($$ select status::text from orders where id = '00000000-0000-0000-0000-000000000103' $$,
  $$ values ('cancelled') $$, 'the cancelled order says so');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000101', 'cancelled') $$, '22023', null,
  'a customer cannot cancel an order that is already cooked');
select throws_ok($$ select public.set_order_status((select id from placed), 'cooking') $$, '22023', null,
  'a customer cannot move their order forward');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000102', 'cancelled') $$, '42501', null,
  'a customer cannot cancel someone else''s order');
select throws_ok($$ update orders set status = 'cancelled' where id = '00000000-0000-0000-0000-000000000103' $$, '42501', null,
  'nobody changes a status with a plain update');
select throws_ok($$ update orders set total = 1 where id = (select id from placed) $$, '42501', null,
  'a customer cannot change a total');
select throws_ok($$ select public.advance_delivery('00000000-0000-0000-0000-000000000101') $$, '42501', null,
  'a customer cannot move a delivery');
select throws_ok($$ delete from order_events $$, '42501', null, 'a customer cannot delete events');
select throws_ok($$ select delivery_address from orders $$, '42501', null,
  'nobody reads the address column directly');
select results_eq($$ select public.delivery_address('00000000-0000-0000-0000-000000000101') $$, $$ values ('Абая 10') $$,
  'a customer reads the address of their order');
select throws_ok($$ select public.delivery_address('00000000-0000-0000-0000-000000000102') $$, '42501', null,
  'a customer cannot read the address of someone else''s order');
reset role;

-- ----------------------------------------------------------------- stranger
-- a signed in customer with no orders: being signed in alone opens nothing but the menu

select tests.act_as('00000000-0000-0000-0000-0000000000e1');
select is_empty($$ select id from orders $$, 'a stranger reads no orders');
select is_empty($$ select order_id from order_items $$, 'a stranger reads no order lines');
select is_empty($$ select order_id from deliveries $$, 'a stranger reads no deliveries');
select is_empty($$ select id from order_events $$, 'a stranger reads no events');
select throws_ok($$ select public.delivery_address('00000000-0000-0000-0000-000000000101') $$, '42501', null,
  'a stranger reads no addresses');
select results_eq($$ select count(*)::int from menu_items $$, $$ select available_dishes from expected $$,
  'a stranger reads the menu');
reset role;

-- -------------------------------------------------------------------- staff

select tests.act_as('00000000-0000-0000-0000-0000000000b1');

select results_eq($$ select count(*)::int from orders $$, $$ select staff1_orders + 1 from expected $$,
  'staff read every order of their restaurant, the one placed above included');
select is_empty($$ select id from orders where restaurant_id <> '00000000-0000-0000-0000-0000000000f1' $$,
  'staff read no orders of another restaurant');
select results_eq($$ select count(*)::int from menu_items $$, $$ select staff1_dishes from expected $$,
  'staff also read the dishes their restaurant took off the menu');
select is_empty($$ select id from profiles where id <> auth.uid() $$,
  'staff do not read customers'' profiles');
select is_empty($$ select user_id from restaurant_staff where user_id <> auth.uid() $$,
  'staff do not see who else is hired');
select is_empty($$ select id from audit_log $$, 'staff do not read the audit log');
select results_eq($$ select public.delivery_address((select id from placed)) $$, $$ values ('Абая 10') $$,
  'staff read the address of an open order of their restaurant');
select throws_ok($$ select public.delivery_address('00000000-0000-0000-0000-000000000103') $$, '42501', null,
  'staff cannot read the address of an order that was cancelled');

select lives_ok($$ select public.set_order_status((select id from placed), 'cooking') $$,
  'staff start cooking an order of their restaurant');
select results_eq(
  $$ select type, actor_id, actor_role from order_events
     where order_id = (select id from placed) and type = 'status_cooking' $$,
  $$ values ('status_cooking', '00000000-0000-0000-0000-0000000000b1'::uuid, 'staff') $$,
  'the status change is recorded with who made it');
select throws_ok($$ select public.set_order_status((select id from placed), 'delivered') $$, '22023', null,
  'staff cannot mark an order delivered, only the courier can');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000106', 'cooking') $$, '22023', null,
  'staff cannot move a ready order back to cooking');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000102', 'cooking') $$, '42501', null,
  'staff cannot move an order of another restaurant');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000103', 'cooking') $$, '22023', null,
  'staff cannot bring back an order the customer cancelled');

select lives_ok(
  $$ insert into menu_items (restaurant_id, name, price) values ('00000000-0000-0000-0000-0000000000f1', 'Самса', 600) $$,
  'staff add a dish to their restaurant');
select throws_ok(
  $$ insert into menu_items (restaurant_id, name, price) values ('00000000-0000-0000-0000-0000000000f2', 'Самса', 600) $$,
  '42501', null, 'staff cannot add a dish to another restaurant');
select throws_ok(
  $$ update menu_items set restaurant_id = '00000000-0000-0000-0000-0000000000f2'
     where id = '00000000-0000-0000-0000-000000000011' $$,
  '42501', null, 'staff cannot move a dish to another restaurant');
select is_empty(
  $$ update menu_items set price = 1 where id = '00000000-0000-0000-0000-000000000013' returning id $$,
  'staff cannot change the price at another restaurant');
select lives_ok($$ update menu_items set price = 2500 where id = '00000000-0000-0000-0000-000000000011' $$,
  'staff change a price at their restaurant');
select results_eq(
  $$ select unit_price from order_items where order_id = '00000000-0000-0000-0000-000000000101' $$,
  $$ select plov_price from expected $$, 'a new price does not touch an order already made');

select lives_ok(
  $$ insert into deliveries (order_id, courier_id)
     values ('00000000-0000-0000-0000-000000000104', '00000000-0000-0000-0000-0000000000c2') $$,
  'staff hand a ready order to a courier');
select throws_ok(
  $$ insert into deliveries (order_id, courier_id, status)
     values ('00000000-0000-0000-0000-000000000106', '00000000-0000-0000-0000-0000000000c2', 'delivered') $$,
  '42501', null, 'staff cannot start a delivery as already delivered');
select throws_ok(
  $$ insert into deliveries (order_id, courier_id) values ((select id from placed), '00000000-0000-0000-0000-0000000000c2') $$,
  '42501', null, 'staff cannot hand over an order that is not ready');
select throws_ok(
  $$ insert into deliveries (order_id, courier_id)
     values ('00000000-0000-0000-0000-000000000106', '00000000-0000-0000-0000-0000000000d2') $$,
  '42501', null, 'staff cannot make a customer the courier');
select throws_ok(
  $$ insert into deliveries (order_id, courier_id)
     values ('00000000-0000-0000-0000-000000000107', '00000000-0000-0000-0000-0000000000c1') $$,
  '42501', null, 'staff cannot hand over an order of another restaurant');
select throws_ok($$ select public.advance_delivery('00000000-0000-0000-0000-000000000104') $$, '42501', null,
  'staff cannot move a delivery for the courier');
select lives_ok(
  $$ insert into deliveries (order_id, courier_id) values ('00000000-0000-0000-0000-000000000106', '00000000-0000-0000-0000-0000000000c2') $$,
  'staff hand a second order to the same courier');
select throws_ok(
  $$ insert into restaurant_staff (restaurant_id, user_id) values ('00000000-0000-0000-0000-0000000000f2', auth.uid()) $$,
  '42501', null, 'staff cannot hire themselves at another restaurant');
select throws_ok($$ select public.place_order('00000000-0000-0000-0000-0000000000f1', '[]', 'x', gen_random_uuid()) $$, '42501', null,
  'staff cannot place orders');
reset role;

select tests.act_as('00000000-0000-0000-0000-0000000000b2');
select results_eq($$ select count(*)::int from orders $$, $$ select staff2_orders from expected $$,
  'staff of the other restaurant read their own orders');
select is_empty($$ select id from orders where restaurant_id = '00000000-0000-0000-0000-0000000000f1' $$,
  'and none of the first restaurant');
reset role;

-- ------------------------------------------------------------------ courier

select tests.act_as('00000000-0000-0000-0000-0000000000c1');

select results_eq($$ select count(*)::int from orders $$, $$ select courier1_orders from expected $$,
  'a courier reads the orders they deliver');
select results_eq($$ select id from orders $$, $$ values ('00000000-0000-0000-0000-000000000101'::uuid) $$,
  'and exactly those');
select results_eq($$ select count(*)::int from deliveries $$, $$ select courier1_orders from expected $$,
  'a courier reads their deliveries');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000101', 'cancelled') $$, '42501', null,
  'a courier cannot change an order');
select throws_ok(
  $$ update deliveries set status = 'delivered' where order_id = '00000000-0000-0000-0000-000000000101' $$,
  '42501', null, 'a courier cannot jump to delivered with an update');
select results_eq($$ select public.delivery_address('00000000-0000-0000-0000-000000000101') $$, $$ values ('Абая 10') $$,
  'a courier reads the address of the order they carry');
select results_eq($$ select public.advance_delivery('00000000-0000-0000-0000-000000000101')::text $$,
  $$ values ('picked_up') $$, 'a courier picks the order up');
select results_eq($$ select public.advance_delivery('00000000-0000-0000-0000-000000000101')::text $$,
  $$ values ('delivered') $$, 'then delivers it');
select results_eq($$ select status::text from orders where id = '00000000-0000-0000-0000-000000000101' $$,
  $$ values ('delivered') $$, 'delivering closes the order');
select throws_ok($$ select public.advance_delivery('00000000-0000-0000-0000-000000000101') $$, '22023', null,
  'a finished delivery does not move again');
select throws_ok($$ select public.delivery_address('00000000-0000-0000-0000-000000000101') $$, '42501', null,
  'once it is delivered, the courier no longer reads the address');
select throws_ok($$ select public.advance_delivery('00000000-0000-0000-0000-000000000104') $$, '42501', null,
  'a courier cannot move another courier''s delivery');
select results_eq(
  $$ select type from order_events where order_id = '00000000-0000-0000-0000-000000000101'
       and actor_id = auth.uid() and type like 'delivery_%' order by id $$,
  $$ values ('delivery_picked_up'), ('delivery_delivered') $$,
  'every step of the delivery is recorded with the courier');
select is_empty($$ select id from profiles where id <> auth.uid() $$,
  'a courier does not read the customer''s profile');
reset role;

select tests.act_as('00000000-0000-0000-0000-0000000000c2');
select results_eq($$ select id from orders order by id $$, $$ values ('00000000-0000-0000-0000-000000000104'::uuid), ('00000000-0000-0000-0000-000000000106'::uuid) $$,
  'another courier reads only the orders handed to them');
select results_eq($$ select public.advance_delivery('00000000-0000-0000-0000-000000000106')::text $$, $$ values ('picked_up') $$,
  'the second courier picks one of them up');
reset role;

select tests.act_as('00000000-0000-0000-0000-0000000000b1');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000106', 'cancelled') $$, '22023', null,
  'staff cannot cancel an order the courier has already picked up');
reset role;

-- ------------------------------------------------------------ cash register

update expected set
  register_dishes = (select count(*)::int from menu_items where restaurant_id = '00000000-0000-0000-0000-0000000000f1'),
  register_orders = (select count(*)::int from orders where restaurant_id = '00000000-0000-0000-0000-0000000000f1');

select tests.act_as_register('00000000-0000-0000-0000-0000000000f1');

select results_eq($$ select count(*)::int from menu_items $$, $$ select register_dishes from expected $$,
  'a register reads the whole menu of its restaurant');
select is_empty($$ select id from menu_items where restaurant_id <> '00000000-0000-0000-0000-0000000000f1' $$,
  'a register reads no other restaurant''s menu');
select lives_ok($$ update menu_items set is_available = false where id = '00000000-0000-0000-0000-000000000011' $$,
  'a register puts a dish on the stop list');
select throws_ok($$ update menu_items set price = 1 where id = '00000000-0000-0000-0000-000000000011' $$, '42501', null,
  'a register cannot change a price');
select is_empty(
  $$ update menu_items set is_available = false where id = '00000000-0000-0000-0000-000000000013' returning id $$,
  'a register cannot stop a dish of another restaurant');
select throws_ok($$ insert into menu_items (restaurant_id, name, price) values ('00000000-0000-0000-0000-0000000000f1', 'x', 1) $$, '42501', null,
  'a register cannot add dishes');
select results_eq($$ select count(*)::int from orders $$, $$ select register_orders from expected $$,
  'a register reads the orders of its restaurant');
select is_empty($$ select id from orders where restaurant_id <> '00000000-0000-0000-0000-0000000000f1' $$,
  'a register reads no other restaurant''s orders');
select lives_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000108', 'cooking') $$,
  'the kitchen starts cooking through the register');
select results_eq($$ select status::text from orders where id = '00000000-0000-0000-0000-000000000108' $$, $$ values ('cooking') $$,
  'the order says so');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000108', 'delivered') $$, '22023', null,
  'a register cannot mark an order delivered');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000102', 'cooking') $$, '42501', null,
  'a register cannot move an order of another restaurant');
select throws_ok($$ select id from profiles $$, '42501', null, 'a register cannot read people');
select throws_ok($$ select order_id from deliveries $$, '42501', null, 'a register cannot read deliveries');
select throws_ok($$ select public.delivery_address('00000000-0000-0000-0000-000000000108') $$, '42501', null,
  'a register does not read addresses: the kitchen does not need them');
select throws_ok($$ select public.place_order('00000000-0000-0000-0000-0000000000f1', '[]', 'x', gen_random_uuid()) $$, '42501', null,
  'a register cannot place orders');
reset role;

select tests.act_as('00000000-0000-0000-0000-0000000000d1');
select is_empty($$ select id from menu_items where id = '00000000-0000-0000-0000-000000000011' $$,
  'a dish on the stop list disappears from the customer''s menu at once');
reset role;

select results_eq(
  $$ select actor_id, actor_role, actor_restaurant from order_events
     where order_id = '00000000-0000-0000-0000-000000000108' and type = 'status_cooking' $$,
  $$ values (null::uuid, 'integration', '00000000-0000-0000-0000-0000000000f1'::uuid) $$,
  'a status the register set is recorded as the register of that restaurant, not as nobody');

-- -------------------------------------------------------------------- admin

update expected set all_orders = (select count(*)::int from orders);

select tests.act_as('00000000-0000-0000-0000-0000000000a1');

select results_eq($$ select count(*)::int from orders $$, $$ select all_orders from expected $$,
  'an admin reads every order');
select results_eq($$ select count(*)::int from profiles $$, $$ select all_profiles from expected $$,
  'an admin reads every profile');
select lives_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000102', 'cancelled') $$,
  'an admin cancels any order');
select results_eq(
  $$ select actor_id from order_events where order_id = '00000000-0000-0000-0000-000000000102' and type = 'status_cancelled' $$,
  $$ values ('00000000-0000-0000-0000-0000000000a1'::uuid) $$, 'and the cancel is recorded with the admin');
select lives_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000104', 'cancelled') $$,
  'an admin cancels an order a courier has not picked up yet');
select throws_ok($$ select public.set_order_status('00000000-0000-0000-0000-000000000106', 'cancelled') $$, '22023', null,
  'not even an admin cancels an order that is on its way');
select lives_ok($$ insert into restaurants (name) values ('Restaurant Three') $$, 'an admin adds a restaurant');
select lives_ok(
  $$ insert into restaurant_staff (restaurant_id, user_id)
     values ('00000000-0000-0000-0000-0000000000f2', '00000000-0000-0000-0000-0000000000b1') $$,
  'an admin hires staff');
select results_eq(
  $$ select actor_role, actor_restaurant, old_row ->> 'is_available', new_row ->> 'is_available' from audit_log
     where table_name = 'menu_items' and actor_role = 'integration' $$,
  $$ values ('integration', '00000000-0000-0000-0000-0000000000f1'::uuid, 'true', 'false') $$,
  'an admin sees in the audit log that the register put a dish on the stop list');
select results_eq(
  $$ select actor_id, old_row ->> 'price', new_row ->> 'price' from audit_log
     where table_name = 'menu_items' and action = 'update' and actor_role = 'staff' $$,
  $$ values ('00000000-0000-0000-0000-0000000000b1'::uuid, (select plov_price::text from expected), '2500') $$,
  'and who changed a price, from what to what');
select results_eq(
  $$ select count(*)::int from audit_log where table_name = 'restaurant_staff' and action = 'insert' and actor_role = 'admin' $$,
  $$ select 1 $$, 'and the hire they just made');
select throws_ok($$ delete from audit_log $$, '42501', null, 'an admin cannot delete from the audit log');
select results_eq($$ select public.delivery_address('00000000-0000-0000-0000-000000000101') $$, $$ values ('Абая 10') $$,
  'an admin reads the address of a delivered order');
select throws_ok($$ update order_events set type = 'placed' $$, '42501', null, 'an admin cannot rewrite the event log');
select throws_ok($$ delete from order_events $$, '42501', null, 'an admin cannot delete from the event log');
select throws_ok($$ update profiles set role = 'admin' where id = '00000000-0000-0000-0000-0000000000d1' $$, '42501', null,
  'roles are not changed through the api, not even by an admin');
reset role;

select tests.act_as('00000000-0000-0000-0000-0000000000c2');
select throws_ok($$ select public.advance_delivery('00000000-0000-0000-0000-000000000104') $$, '22023', null,
  'a courier cannot deliver an order that was cancelled');
reset role;

-- -------------------------------------------------- a hire takes effect at once

select tests.act_as('00000000-0000-0000-0000-0000000000b1');
select ok((select count(*) from orders where restaurant_id = '00000000-0000-0000-0000-0000000000f2') > 0,
  'staff hired at a second restaurant read its orders right away');
reset role;

select * from finish();
rollback;
