-- a phone on a bad network sends "place order" twice, or the app retries after a timeout that hid a success.
-- the client makes up a key once per order and sends it with every try; the same key gives back the order
-- it already made instead of a second one

alter table orders add column idempotency_key uuid;
create unique index orders_customer_idempotency_key on orders (customer_id, idempotency_key);

drop function public.place_order(uuid, jsonb, text);

create function public.place_order(restaurant uuid, items jsonb, address text, idempotency_key uuid)
returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  new_order uuid;
begin
  if not private.has_role('customer') then
    raise exception 'only customers place orders' using errcode = '42501';
  end if;
  if idempotency_key is null then
    raise exception 'an order needs an idempotency key' using errcode = '22023';
  end if;

  -- two tries with one key can arrive at the same moment, so the key is locked before it is checked
  perform pg_advisory_xact_lock(hashtextextended(auth.uid()::text || idempotency_key::text, 0));
  select id into new_order
  from public.orders
  where customer_id = auth.uid() and orders.idempotency_key = place_order.idempotency_key;
  if found then
    return new_order;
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

  insert into public.orders (restaurant_id, customer_id, total, delivery_address, idempotency_key)
  values (restaurant, auth.uid(), 0, address, idempotency_key)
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

revoke all on function public.place_order(uuid, jsonb, text, uuid) from public, anon;
grant execute on function public.place_order(uuid, jsonb, text, uuid) to authenticated;
