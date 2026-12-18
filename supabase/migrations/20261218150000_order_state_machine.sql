-- the status of an order used to be changed by three update policies, which could only say which statuses
-- are allowed, not from where: staff could move a ready order back to cooking, or cancel one the courier
-- already carried. now every change goes through set_order_status and a table of allowed steps

-- who may move an order from one status to another. a step that is not here is not allowed.
-- delivered is not here at all: only advance_delivery reaches it
create table private.order_transitions (
  actor text not null check (actor in ('customer', 'staff', 'admin')),
  from_status public.order_status not null,
  to_status public.order_status not null,
  primary key (actor, from_status, to_status)
);

insert into private.order_transitions (actor, from_status, to_status) values
  ('customer', 'new', 'cancelled'),
  ('staff', 'new', 'cooking'),
  ('staff', 'cooking', 'ready'),
  ('staff', 'new', 'cancelled'),
  ('staff', 'cooking', 'cancelled'),
  ('staff', 'ready', 'cancelled'),
  ('admin', 'new', 'cooking'),
  ('admin', 'cooking', 'ready'),
  ('admin', 'new', 'cancelled'),
  ('admin', 'cooking', 'cancelled'),
  ('admin', 'ready', 'cancelled');

create function public.set_order_status(an_order uuid, new_status public.order_status)
returns public.order_status
language plpgsql security definer set search_path = '' as $$
declare
  the_order public.orders;
  caller text;
begin
  select * into the_order from public.orders where id = an_order for update;
  -- an order the caller cannot see looks the same as one that does not exist
  if not found then
    raise exception 'order not found' using errcode = '42501';
  end if;

  caller := case
    when private.is_admin() then 'admin'
    when the_order.restaurant_id in (select private.my_restaurants()) then 'staff'
    when the_order.customer_id = auth.uid() then 'customer'
  end;
  if caller is null then
    raise exception 'order not found' using errcode = '42501';
  end if;

  if not exists (
    select 1 from private.order_transitions t
    where t.actor = caller and t.from_status = the_order.status and t.to_status = new_status
  ) then
    raise exception '% cannot move an order from % to %', caller, the_order.status, new_status
      using errcode = '22023';
  end if;

  -- the courier is already on the way: the food has left the restaurant
  if new_status = 'cancelled'
     and exists (select 1 from public.deliveries where order_id = an_order and status <> 'assigned') then
    raise exception 'the courier has already picked this order up' using errcode = '22023';
  end if;

  update public.orders set status = new_status where id = an_order;
  return new_status;
end;
$$;

revoke all on function public.set_order_status(uuid, public.order_status) from public, anon;
grant execute on function public.set_order_status(uuid, public.order_status) to authenticated;

drop policy "staff move orders of their restaurant" on orders;
drop policy "a customer cancels their order before cooking starts" on orders;
drop policy "admins change any order" on orders;
revoke update on orders from authenticated;
