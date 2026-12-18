-- what a client must not decide goes through these functions instead of a write policy:
-- the prices of an order and the steps of a delivery. they run as their owner, so each one checks
-- the caller itself before it writes

-- items: [{"menu_item_id": "...", "quantity": 2}, ...]
create function public.place_order(restaurant uuid, items jsonb, address text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  new_order uuid;
begin
  if not private.has_role('customer') then
    raise exception 'only customers place orders' using errcode = '42501';
  end if;
  if jsonb_typeof(items) <> 'array' or jsonb_array_length(items) = 0 then
    raise exception 'an order needs at least one dish' using errcode = '22023';
  end if;
  if exists (
    select 1
    from jsonb_to_recordset(items) as wanted (menu_item_id uuid, quantity integer)
    left join public.menu_items m
      on m.id = wanted.menu_item_id and m.restaurant_id = restaurant and m.is_available
    where m.id is null
  ) then
    raise exception 'a dish is not on this restaurant''s menu' using errcode = '22023';
  end if;

  insert into public.orders (restaurant_id, customer_id, total, delivery_address)
  values (restaurant, auth.uid(), 0, address)
  returning id into new_order;

  -- prices come from the menu, never from the client
  insert into public.order_items (order_id, menu_item_id, quantity, unit_price)
  select new_order, m.id, wanted.quantity, m.price
  from jsonb_to_recordset(items) as wanted (menu_item_id uuid, quantity integer)
  join public.menu_items m on m.id = wanted.menu_item_id;

  update public.orders
  set total = (select sum(quantity * unit_price) from public.order_items where order_id = new_order)
  where id = new_order;

  insert into public.order_events (order_id, actor_id, type) values (new_order, auth.uid(), 'placed');
  return new_order;
end;
$$;

-- moves the caller's delivery one step: assigned, picked_up, delivered. a courier cannot skip a step
-- or go back, and delivering closes the order
create function public.advance_delivery(an_order uuid) returns public.delivery_status
language plpgsql security definer set search_path = '' as $$
declare
  current_status public.delivery_status;
  next_status public.delivery_status;
  order_status public.order_status;
begin
  -- the order is locked too: it may have been cancelled after the courier got it
  select status into order_status from public.orders where id = an_order for update;
  select status into current_status
  from public.deliveries
  where order_id = an_order and courier_id = auth.uid()
  for update;
  if not found then
    raise exception 'this is not your delivery' using errcode = '42501';
  end if;

  if order_status <> 'ready' then
    raise exception 'the order is %, not ready to deliver', order_status using errcode = '22023';
  end if;

  next_status := case current_status
    when 'assigned' then 'picked_up'::public.delivery_status
    when 'picked_up' then 'delivered'::public.delivery_status
  end;
  if next_status is null then
    raise exception 'this delivery is already finished' using errcode = '22023';
  end if;

  update public.deliveries set status = next_status, updated_at = now() where order_id = an_order;
  if next_status = 'delivered' then
    update public.orders set status = 'delivered' where id = an_order;
  end if;
  insert into public.order_events (order_id, actor_id, type)
  values (an_order, auth.uid(), 'delivery_' || next_status);
  return next_status;
end;
$$;

-- a status change made through a policy, by staff, a customer or an admin, is recorded with who made it
create function private.record_status_change() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.status is distinct from old.status then
    insert into public.order_events (order_id, actor_id, type)
    values (new.id, auth.uid(), 'status_' || new.status);
  end if;
  return new;
end;
$$;

create trigger record_status_change after update of status on public.orders
  for each row execute function private.record_status_change();

create function private.record_courier_assigned() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.order_events (order_id, actor_id, type) values (new.order_id, auth.uid(), 'courier_assigned');
  return new;
end;
$$;

create trigger record_courier_assigned after insert on public.deliveries
  for each row execute function private.record_courier_assigned();

-- postgres lets everyone execute a new function, and supabase also grants it to anon
revoke all on function public.place_order(uuid, jsonb, text) from public, anon;
revoke all on function public.advance_delivery(uuid) from public, anon;
grant execute on function public.place_order(uuid, jsonb, text) to authenticated;
grant execute on function public.advance_delivery(uuid) to authenticated;
revoke all on function private.record_status_change() from public;
revoke all on function private.record_courier_assigned() from public;
