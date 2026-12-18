-- the delivery address is personal data, and the restaurant and the courier need it only while the order
-- is on its way. a policy chooses rows, not columns, so the column itself is closed and delivery_address()
-- gives it out: always to the customer and to admins, to staff and the courier only while the order is open

revoke select on orders from authenticated, integration;
grant select (id, restaurant_id, customer_id, status, total, created_at, idempotency_key)
  on orders to authenticated, integration;

create function public.delivery_address(an_order uuid) returns text
language plpgsql stable security definer set search_path = '' as $$
declare
  the_order public.orders;
begin
  select * into the_order from public.orders where id = an_order;
  if not found then
    raise exception 'order not found' using errcode = '42501';
  end if;

  if the_order.customer_id = auth.uid() or private.is_admin() then
    return the_order.delivery_address;
  end if;

  if the_order.status in ('new', 'cooking', 'ready')
     and (the_order.restaurant_id in (select private.my_restaurants())
          or the_order.id in (select private.my_deliveries())) then
    return the_order.delivery_address;
  end if;

  -- the same answer for an order that is closed and one the caller never had
  raise exception 'the address is not available' using errcode = '42501';
end;
$$;

revoke all on function public.delivery_address(uuid) from public, anon;
grant execute on function public.delivery_address(uuid) to authenticated;
