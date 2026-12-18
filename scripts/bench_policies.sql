-- how long the policies take on a realistic amount of data. not a test: it prints plans and times.
-- run: psql "$DATABASE_URL" -f scripts/bench_policies.sql
-- everything happens in one transaction and is rolled back
begin;

insert into auth.users (id, email) values
  ('00000000-0000-0000-0000-0000000000b1', 'staff@bench.local'),
  ('00000000-0000-0000-0000-0000000000d1', 'customer@bench.local');
insert into profiles (id, role) values
  ('00000000-0000-0000-0000-0000000000b1', 'staff'),
  ('00000000-0000-0000-0000-0000000000d1', 'customer');

-- 50 restaurants, the staff member works at one of them
insert into restaurants (id, name)
select gen_random_uuid(), 'Restaurant ' || n from generate_series(1, 50) n;
insert into restaurant_staff (restaurant_id, user_id)
select id, '00000000-0000-0000-0000-0000000000b1' from restaurants order by name limit 1;

-- 10 000 orders spread over the restaurants
insert into orders (restaurant_id, customer_id, total, delivery_address)
select r.id, '00000000-0000-0000-0000-0000000000d1', 1000, 'Абая 10'
from generate_series(1, 200) n cross join restaurants r;
analyze restaurants, restaurant_staff, orders, profiles;

select set_config('request.jwt.claims', '{"sub": "00000000-0000-0000-0000-0000000000b1", "role": "authenticated"}', true);
set local role authenticated;

explain (analyze, costs off, timing on, summary on)
select count(*) from orders;

rollback;
