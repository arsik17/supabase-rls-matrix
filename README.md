# supabase-rls-matrix

[![ci](https://github.com/arsik17/supabase-rls-matrix/actions/workflows/ci.yml/badge.svg)](https://github.com/arsik17/supabase-rls-matrix/actions/workflows/ci.yml)

The access layer of a food delivery backend on Supabase: who can read and change which rows, written as Postgres row level security and proven by 150 pgTAP assertions. Customers order, restaurant staff cook, couriers deliver, a restaurant's cash register keeps the stop list, admins see everything, and everyone else, signed in or not, sees nothing but the menu.

It is a companion to [food-order-agent](https://github.com/arsik17/food-order-agent), the bot that takes orders in free text. The bot talks to the database with a service role; this is the layer a restaurant app and a courier app would go through.

The approach comes from a commercial project, see [where the approach comes from](#where-the-approach-comes-from). The schema and the code here are written from scratch for this repository.

## Who can do what

| Table | Customer | Restaurant staff | Courier | Cash register | Admin |
| --- | --- | --- | --- | --- | --- |
| `profiles` | read and rename own | read own | read own | | read all |
| `restaurants` | read | read | read | | read, write |
| `restaurant_staff` | | read own hires | | | read, hire, fire |
| `menu_items` | read available | read all of own restaurant, write own restaurant | read available | read own restaurant, switch `is_available` | read, write all |
| `orders` | read own; `place_order`; cancel while `new` | read own restaurant; cook, make ready, cancel | read the ones they deliver | read own restaurant; cook, make ready, cancel | read all; cook, make ready, cancel |
| `order_items` | read with the order | read with the order | read with the order | read with the order | read all |
| `deliveries` | read for own orders | read; hand a `ready` order to a courier | read own; `advance_delivery` | | read, assign |
| `order_events` | read with the order | read with the order | read with the order | | read all |

Order statuses change only through `set_order_status`, along the steps in `private.order_transitions`.

Nobody changes a role, a price inside an order, a total or the event log through the API, not even an admin. `anon` has no grants and no policies at all.

## Decisions

- **Grants decide what, policies decide which rows.** Supabase grants every table to `anon` and `authenticated` by default, so the migration takes everything back and grants per statement and per column: a user may update `full_name` on `profiles` but not `role`, and a cash register may update `is_available` on a dish but not its price. A policy cannot express "this column only"; a column grant can.
- **What a client must not decide goes through a function, not a write policy.** There is no insert policy on `orders`: `place_order` takes dish ids and quantities, checks that every dish is available at that restaurant and copies prices from the menu. A delivery moves only one step at a time through `advance_delivery`, which also refuses an order that was cancelled after the courier got it. A policy sees one row; these rules need several.
- **Helpers for policies are `security definer` in a private schema.** The order policy asks "does this user deliver it?", and the delivery policy asks "can this user see the order?". Written as plain subqueries, each table's policies would call the other's forever. As `security definer` functions with a fixed `search_path` in a schema the API does not expose, they read the tables directly.
- **A policy compares rows with a set computed once, not with a function called per row.** The first version asked `can_see_order(id)` for every row; a staff member counting their orders among 10 000 took 619 ms. Now a policy asks once per query for "the restaurants I work at" and "the orders I deliver", wraps every call in `(select ...)` so Postgres runs it once, and compares rows with a hashed set: 0.86 ms for the same query. The matrix passed unchanged before and after, which is the point of having it. Measured with [scripts/bench_policies.sql](scripts/bench_policies.sql).
- **Statuses move along a table of allowed steps.** Update policies could only say which statuses a role may write, not from where: staff could move a ready order back to cooking. Now `set_order_status` finds out who is calling (customer of the order, staff of its restaurant, its cash register or an admin) and looks the step up in `private.order_transitions`; a step that is not there is refused. An order the courier has picked up cannot be cancelled by anyone, and `delivered` is reached only through `advance_delivery`.
- **A cash register gets its own role, not the service role.** A POS like iiko or r_keeper keeps the stop list and reports kitchen statuses. With the service role it would skip every policy. Here it calls the API with a JWT that says `role: integration` and its restaurant id; the role can switch dishes on and off and move orders of that restaurant, and nothing else: no people, no deliveries, no prices, no event log.
- **An order is placed once per idempotency key.** The client makes up a key per order and sends it with every try; a retry after a timeout gives back the first order instead of a second one. Two tries at the same moment are serialized with an advisory lock on the key. The request leaves a fingerprint, so the same key with other dishes is refused instead of quietly answered with the old order.
- **Every change leaves a record with its author.** Order changes go to `order_events`; changes to restaurants, hires and dishes, the stop list included, go to `audit_log` with the old and new row. One trigger fills in the author of every event, so no function can forget it: the user, the kind of caller (customer, staff, courier, admin, cash register or a system script with the service role) and, for a register, its restaurant. A register has no user id, and before this its changes were recorded with an empty author. Only admins read the audit log, and nobody changes either log.
- **The address is personal data, given out while it is needed.** A policy chooses rows, not columns, so the `delivery_address` column is closed and `delivery_address()` gives it out: always to the customer and to admins, to the restaurant and the courier only while the order is open. A cash register never gets it: the kitchen does not need it.

## Where the approach comes from

I first built a matrix like this for a commercial home maintenance platform: an admin, technician and homeowner app on Supabase with an offline cache on the technician's phone, tested in the end with 119 pgTAP assertions. The client's code is not mine to publish, so this repository rebuilds the approach on a new schema. Its rules come from two problems on that project:

- **The first matrix had counts written into it and did not run in CI.** It had 23 assertions comparing what each role could see with numbers taken from the seed data. As the data moved on, 6 of them were failing and nobody noticed. The rewrite computed expected values from the tables under owner rights, added writes, and put the matrix in CI.
- **The offline queue lost a technician's writes without a sign.** Changes made offline were replayed with an upsert, and PostgREST runs an upsert as `INSERT ... ON CONFLICT`, which needs an insert policy even when the row exists. Technicians had none, so the server refused their edits while the app's optimistic cache showed them as saved; the next visit of a recurring job, created on the phone, never reached the server either. A matrix that tested only reads could not have caught it. The fix replayed updates as plain updates and added a narrow insert policy for the one insert a technician needs, and from then on the matrix tested every write and every kind of denial.

## How the tests work

[supabase/tests/structure_test.sql](supabase/tests/structure_test.sql) checks rules about the schema by reading the catalog: every table in `public` has row level security, `anon` has no grants, no policy applies to every role, every private function has a fixed `search_path`, every helper a policy calls is `security definer` (found by reading the policies themselves), and the column grants above. These checks also cover tables added later: a new table without row level security fails here.

[supabase/tests/rls_matrix_test.sql](supabase/tests/rls_matrix_test.sql) acts as each role the way PostgREST does, with the user id in `request.jwt.claims` and the `authenticated` role, and follows one rule set:

1. **No count is written into a test.** Expected values are computed from the same tables with owner rights before anyone is impersonated, so a test checks the policy, not the fixtures of today.
2. **Writes are tested as much as reads,** and a denial is checked by its real shape. A row hidden by `using` makes an update affect 0 rows, which an app can mistake for success, so it is asserted with `is_empty(... returning ...)`. A row stopped by `with check`, or a missing grant, raises `42501` and is asserted with `throws_ok`.
3. **Fixtures prove the policy looks at the relationship, not just the role:** a stranger is a signed in customer with no orders; a second courier sees only the orders handed to them; staff hired at a second restaurant see its orders at once; a dish the cash register puts on the stop list disappears from a customer's menu at once.

A test that cannot fail proves nothing, so the suite was also run against broken versions of the schema: row level security turned off on one table, a grant given to `anon`, a price grant given to the cash register, the old policies below. Each time the right assertions failed.

An automated security review of the first version found three holes, all closed before the first push and each now covered by a test:

- staff could insert a delivery that started as `delivered`, because insert was granted on the whole row; it is now granted on `order_id` and `courier_id` only;
- staff could move a cancelled or delivered order back to `cooking`, because the update policy did not look at the current status;
- a courier could deliver an order that had been cancelled after it was handed over, because `advance_delivery` did not lock and check the order.

## Running it

Needs Docker and the Supabase CLI. The local ports are moved by a thousand (55321 and up), so it runs next to another Supabase project.

```bash
supabase db start
supabase test db
```

CI runs the same two commands on every push. To see what the order policy costs on 10 000 orders:

```bash
psql postgresql://postgres:postgres@127.0.0.1:55322/postgres -f scripts/bench_policies.sql
```

## Limitations

- One role per user. A person who is both a courier and a customer needs two accounts.
- A role is global, not per restaurant: someone who owns one restaurant and cooks at another cannot be described. The usual fix puts memberships into the JWT with a Supabase auth hook, at a price: a fired employee keeps access until their token expires.
- The cash register's JWT is signed with the project secret by hand; there is no rotation or revocation of a single register's key.
- Closing the address column means a client cannot `select *` from `orders`; it names the columns it needs.
- The audit log keeps whole rows. Restaurants and dishes hold no personal data, but a table that does would need its personal fields left out of the log.
- Storage buckets and realtime channels have policies of their own and are not covered here.
- Roles and hires are changed with the service role or by an admin hire; there is no invitation flow.
- Test users are inserted into `auth.users` directly with an id and an email, not through Supabase Auth.
