-- an order event used to keep only the user id. a cash register has none, and neither has the service role,
-- so a status set by the kitchen and one set by a script both showed an empty author.
-- now every event says which kind of caller made it, and a register's event says which restaurant's

create function private.current_actor_role() returns text
language sql stable security definer set search_path = '' as $$
  select case
    when private.integration_restaurant() is not null then 'integration'
    when auth.uid() is not null then (select role::text from public.profiles where id = auth.uid())
    else 'system'
  end;
$$;

revoke all on function private.current_actor_role() from public;
grant execute on function private.current_actor_role() to authenticated, integration;

alter table order_events
  add column actor_role text not null default 'system'
    check (actor_role in ('customer', 'staff', 'courier', 'admin', 'integration', 'system')),
  add column actor_restaurant uuid references restaurants (id);

-- one trigger fills the author for every writer, so no function can forget it or give a wrong one
create function private.fill_event_actor() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  new.actor_id := auth.uid();
  new.actor_role := private.current_actor_role();
  new.actor_restaurant := private.integration_restaurant();
  return new;
end;
$$;

revoke all on function private.fill_event_actor() from public;

create trigger fill_event_actor before insert on order_events
  for each row execute function private.fill_event_actor();
