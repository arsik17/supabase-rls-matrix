-- changes to who works where and what the menu says were not recorded anywhere. a price that changed, a dish
-- that went on the stop list, a hire: now each one is a row here with the old and the new values and who did it.
-- only admins read it, and nobody changes it

create table audit_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  actor_id uuid references profiles (id),
  actor_role text not null,
  actor_restaurant uuid references restaurants (id),
  table_name text not null,
  action text not null check (action in ('insert', 'update', 'delete')),
  old_row jsonb,
  new_row jsonb
);

create index on audit_log (table_name, at desc);

alter table audit_log enable row level security;
revoke all on audit_log from anon, authenticated;
grant select on audit_log to authenticated;

create policy "admins read the audit log" on audit_log
  for select to authenticated using ((select private.is_admin()));

create function private.record_change() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.audit_log (actor_id, actor_role, actor_restaurant, table_name, action, old_row, new_row)
  values (
    auth.uid(),
    private.current_actor_role(),
    private.integration_restaurant(),
    tg_table_name,
    lower(tg_op),
    case when tg_op <> 'INSERT' then to_jsonb(old) end,
    case when tg_op <> 'DELETE' then to_jsonb(new) end
  );
  return null;
end;
$$;

revoke all on function private.record_change() from public;

create trigger record_change after insert or update or delete on restaurants
  for each row execute function private.record_change();
create trigger record_change after insert or update or delete on restaurant_staff
  for each row execute function private.record_change();
create trigger record_change after insert or update or delete on menu_items
  for each row execute function private.record_change();
