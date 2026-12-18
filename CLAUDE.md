# supabase-rls-matrix

## git

- conventional commits: `feat`, `fix`, `chore`, `test`, `docs`, `refactor`
- one short lowercase line, no trailing period, no body
- one logical change per commit

## database

- every table gets row level security in the same migration that creates it
- `anon` has no policies and no grants, ever
- what a client must not decide (prices, totals, status steps) goes through a `security definer` function,
  not through a write policy
- helper functions used by policies are `security definer`, `stable`, have a fixed `search_path`
  and live in a schema the API does not expose
- schema changes only through `supabase/migrations`

## tests

- every policy has a test for what it allows and for what it denies, on reads and on writes
- tests never hardcode counts from fixtures: expected values are computed under owner rights first
- a denial is asserted by its real shape: a row filtered by `using` affects 0 rows,
  a row rejected by `with check` or a missing grant raises 42501

## readme

- update it as the project changes
- keep a limitations section
