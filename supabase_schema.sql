create extension if not exists pgcrypto;

create table if not exists public.staff (
  name_key text primary key, name text not null, password_hash text not null,
  role text not null check (role in ('admin','staff')), activated boolean not null default false
);
create table if not exists public.sessions (
  token_hash text primary key, staff_key text not null references public.staff(name_key) on delete cascade,
  expires_at timestamptz not null
);
create table if not exists public.bookings (
  id uuid primary key, day date not null, spot text not null, client text not null, phone text not null,
  start_min integer not null, end_min integer not null, guests integer not null, note text not null default '',
  stage text not null check (stage in ('EXPECTED','SEATED','FINISHED')), revision integer not null default 1,
  end_at timestamptz not null, actor text not null, changed_at timestamptz not null default now(),
  action text not null, removed boolean not null default false, history_hidden boolean not null default false
);
create index if not exists bookings_month on public.bookings(day, spot);
create table if not exists public.events (
  seq bigint generated always as identity primary key, booking_id uuid not null, day date not null, spot text not null,
  client text not null, start_min integer not null, end_min integer not null, guests integer not null,
  action text not null, actor text not null, changed_at timestamptz not null default now(), changes text not null default ''
);
create index if not exists events_booking on public.events(booking_id, seq desc);
create table if not exists public.room_state (id integer primary key check (id=1), revision bigint not null default 0);
insert into public.room_state(id, revision) values (1,0) on conflict (id) do nothing;

create or replace function public.tablemap_api(p_route text, p_payload jsonb default '{}'::jsonb, p_token text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare s staff; b bookings; r jsonb; k text; token_hash text; current_revision bigint; day_value date;
begin
  if p_route = 'login' then
    k := lower(replace(trim(p_payload->>'name'),'ё','е'));
    if length(k) < 4 or length(p_payload->>'password') < 6 then raise exception using errcode='P0001', message='bad_login'; end if;
    select * into s from staff where name_key=k;
    if s is null then
      insert into staff(name_key,name,password_hash,role,activated)
      values(k,trim(p_payload->>'name'),crypt(p_payload->>'password',gen_salt('bf')),
        case when not exists(select 1 from staff) then 'admin' else 'staff' end,true) returning * into s;
    elsif s.password_hash <> crypt(p_payload->>'password',s.password_hash) then
      raise exception using errcode='P0001', message='bad_login';
    end if;
    token_hash := encode(digest(gen_random_bytes(32),'sha256'),'hex');
    insert into sessions(token_hash,staff_key,expires_at) values(token_hash,s.name_key,now()+interval '30 days');
    return jsonb_build_object('token',token_hash,'name',s.name,'admin',s.role='admin');
  end if;
  if p_token is null then raise exception using errcode='P0001', message='signed_out'; end if;
  select st.* into s from sessions se join staff st on st.name_key=se.staff_key
    where se.token_hash=p_token and se.expires_at>now();
  if s is null then raise exception using errcode='P0001', message='signed_out'; end if;
  if p_route='logout' then delete from sessions where token_hash=p_token; return jsonb_build_object('ok',true); end if;
  if p_route='bookings' then
    day_value := ((p_payload->>'month') || '-01')::date;
    select revision into current_revision from room_state where id=1;
    if p_payload ? 'known' and (p_payload->>'known')::bigint=current_revision then return jsonb_build_object('revision',current_revision,'unchanged',true); end if;
    return jsonb_build_object('revision',current_revision,'bookings',coalesce((select jsonb_agg(jsonb_build_object('id',id,'day',day,'spot',spot,'client',client,'phone',phone,'start',start_min,'end',end_min,'guests',guests,'note',note,'stage',stage,'revision',revision) order by day,start_min,id) from bookings where not removed and not history_hidden and day between day_value-1 and (day_value+interval '1 month')::date), '[]'::jsonb));
  end if;
  if p_route='save' then
    if (p_payload->>'revision')::int=0 then
      insert into bookings(id,day,spot,client,phone,start_min,end_min,guests,note,stage,end_at,actor,action)
      values((p_payload->>'id')::uuid,(p_payload->>'day')::date,p_payload->>'spot',p_payload->>'client',p_payload->>'phone',(p_payload->>'start')::int,(p_payload->>'end')::int,(p_payload->>'guests')::int,coalesce(p_payload->>'note',''),p_payload->>'stage',((p_payload->>'day')::date+(p_payload->>'end')::int*interval '1 minute'),s.name,'created');
    else
      update bookings set day=(p_payload->>'day')::date,spot=p_payload->>'spot',client=p_payload->>'client',phone=p_payload->>'phone',start_min=(p_payload->>'start')::int,end_min=(p_payload->>'end')::int,guests=(p_payload->>'guests')::int,note=coalesce(p_payload->>'note',''),stage=p_payload->>'stage',actor=s.name,changed_at=now(),action='edited',revision=revision+1,history_hidden=false where id=(p_payload->>'id')::uuid and revision=(p_payload->>'revision')::int and not removed;
      if not found then raise exception using errcode='P0001',message='stale'; end if;
    end if;
    insert into events(booking_id,day,spot,client,start_min,end_min,guests,action,actor,changes) select id,day,spot,client,start_min,end_min,guests,action,actor,'' from bookings where id=(p_payload->>'id')::uuid;
    update room_state set revision=revision+1 where id=1; return jsonb_build_object('ok',true);
  end if;
  if p_route='remove' then
    update bookings set removed=true,actor=s.name,changed_at=now(),action='removed',revision=revision+1 where id=(p_payload->>'id')::uuid and revision=(p_payload->>'revision')::int and not removed;
    if not found then raise exception using errcode='P0001',message='stale'; end if;
    insert into events(booking_id,day,spot,client,start_min,end_min,guests,action,actor,changes) select id,day,spot,client,start_min,end_min,guests,'removed',actor,'' from bookings where id=(p_payload->>'id')::uuid;
    update room_state set revision=revision+1 where id=1; return jsonb_build_object('ok',true);
  end if;
  if p_route='history' then
    return jsonb_build_object('items',coalesce((select jsonb_agg(to_jsonb(e) order by seq desc) from events e),'[]'::jsonb),'more',false);
  end if;
  if p_route='history_clear' then
    if s.role<>'admin' then raise exception using errcode='P0001',message='forbidden'; end if;
    delete from events; update bookings set history_hidden=true where removed or stage='FINISHED' or end_at<=now(); update room_state set revision=revision+1 where id=1; return jsonb_build_object('ok',true);
  end if;
  if p_route='staff' then
    if s.role<>'admin' then raise exception using errcode='P0001',message='forbidden'; end if;
    k:=lower(replace(trim(p_payload->>'name'),'ё','е')); r:=jsonb_build_object('name',trim(p_payload->>'name'),'password',trim(p_payload->>'password'));
    if length(r->>'password')<1 then raise exception using errcode='P0001',message='invalid_password'; end if;
    insert into staff(name_key,name,password_hash,role,activated) values(k,trim(p_payload->>'name'),crypt(r->>'password',gen_salt('bf')),'staff',false) on conflict(name_key) do update set password_hash=excluded.password_hash,activated=false; return r;
  end if;
  raise exception using errcode='P0001',message='not_found';
exception when others then
  if sqlstate='P0001' then raise; else raise exception using errcode='P0001',message='server_error'; end if;
end $$;

revoke all on function public.tablemap_api(text,jsonb,text) from public;
grant execute on function public.tablemap_api(text,jsonb,text) to anon, authenticated;

create or replace function public.prevent_booking_overlap() returns trigger language plpgsql as $$
begin
  if new.removed = false and new.stage <> 'FINISHED' and exists (
    select 1 from public.bookings x where x.id <> new.id and x.removed = false and x.stage <> 'FINISHED'
      and x.day between new.day - 1 and new.day + 1
      and (x.spot = new.spot or (x.spot like 'window-%' and new.spot like 'window-%'
        and (x.spot like new.spot || '-%' or new.spot like x.spot || '-%')))
      and (x.day::timestamp + x.start_min * interval '1 minute') < (new.day::timestamp + new.end_min * interval '1 minute')
      and (x.day::timestamp + x.end_min * interval '1 minute') > (new.day::timestamp + new.start_min * interval '1 minute')
  ) then raise exception 'overlap'; end if;
  return new;
end $$;
drop trigger if exists booking_overlap_guard on public.bookings;
create trigger booking_overlap_guard before insert or update on public.bookings
for each row execute function public.prevent_booking_overlap();
