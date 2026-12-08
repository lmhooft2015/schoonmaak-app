-- Schoonmaaklijst: één keer uitvoeren in Supabase → SQL Editor → New query → Run.
-- Inloggen gaat met naam + wachtwoord (geen e-mail). Wachtwoorden worden versleuteld (bcrypt) opgeslagen.
-- De tabellen zijn niet direct leesbaar; de app werkt alleen via de functies hieronder.

create extension if not exists pgcrypto with schema extensions;

-- Eerdere versie (met link-code) opruimen, zodat de functies opnieuw gemaakt kunnen worden
drop function if exists public.sm_lees(text);
drop function if exists public.sm_schrijf(text, date, jsonb);

create table if not exists public.schoonmaak_dagen (
  huis       text  not null,
  datum      date  not null,
  data       jsonb not null default '{}'::jsonb,
  bijgewerkt timestamptz not null default now(),
  primary key (huis, datum)
);

create table if not exists public.schoonmaak_gebruikers (
  naam            text primary key,          -- in kleine letters, uniek
  weergave        text not null,             -- naam zoals getypt
  huis            text not null,
  rol             text not null check (rol in ('owner','clean')),
  hash            text not null,
  token           text not null unique,
  fouten          int  not null default 0,
  geblokkeerd_tot timestamptz
);

alter table public.schoonmaak_dagen      enable row level security;
alter table public.schoonmaak_gebruikers enable row level security;
revoke all on public.schoonmaak_dagen, public.schoonmaak_gebruikers from anon, authenticated;

-- Nieuwe lijst + eerste account (opdrachtgever)
create or replace function public.sm_maak_huis(p_naam text, p_ww text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v_token text := encode(gen_random_bytes(24), 'hex');
begin
  if length(trim(p_naam)) < 2 then return json_build_object('fout', 'Kies een naam van minstens 2 letters.'); end if;
  if length(p_ww) < 4 then return json_build_object('fout', 'Kies een wachtwoord van minstens 4 tekens.'); end if;
  if exists (select 1 from schoonmaak_gebruikers where naam = lower(trim(p_naam))) then
    return json_build_object('fout', 'Deze naam is al in gebruik. Kies een andere.');
  end if;
  insert into schoonmaak_gebruikers (naam, weergave, huis, rol, hash, token)
  values (lower(trim(p_naam)), trim(p_naam), encode(gen_random_bytes(18), 'hex'), 'owner', crypt(p_ww, gen_salt('bf')), v_token);
  return json_build_object('token', v_token, 'rol', 'owner', 'naam', trim(p_naam));
end $$;

-- Inloggen; na 8 foute pogingen 15 minuten geblokkeerd
create or replace function public.sm_login(p_naam text, p_ww text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare g schoonmaak_gebruikers;
begin
  select * into g from schoonmaak_gebruikers where naam = lower(trim(p_naam));
  if not found then return json_build_object('fout', 'Naam of wachtwoord klopt niet.'); end if;
  if g.geblokkeerd_tot > now() then
    return json_build_object('fout', 'Te vaak een fout wachtwoord. Probeer het over 15 minuten opnieuw.');
  end if;
  if g.hash = crypt(p_ww, g.hash) then
    update schoonmaak_gebruikers set fouten = 0, geblokkeerd_tot = null where naam = g.naam;
    return json_build_object('token', g.token, 'rol', g.rol, 'naam', g.weergave);
  end if;
  update schoonmaak_gebruikers
     set fouten = case when fouten + 1 >= 8 then 0 else fouten + 1 end,
         geblokkeerd_tot = case when fouten + 1 >= 8 then now() + interval '15 minutes' else null end
   where naam = g.naam;
  return json_build_object('fout', 'Naam of wachtwoord klopt niet.');
end $$;

create or replace function public.sm_lees(p_token text)
returns table (datum date, data jsonb)
language sql security definer set search_path = public as $$
  select d.datum, d.data from schoonmaak_dagen d
  join schoonmaak_gebruikers g on g.huis = d.huis
  where g.token = p_token and d.datum > current_date - 180
  order by d.datum;
$$;

create or replace function public.sm_schrijf(p_token text, p_datum date, p_data jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare v_huis text;
begin
  select huis into v_huis from schoonmaak_gebruikers where token = p_token;
  if v_huis is null then raise exception 'Niet ingelogd'; end if;
  if pg_column_size(p_data) > 100000 then raise exception 'Te veel gegevens'; end if;
  insert into schoonmaak_dagen (huis, datum, data, bijgewerkt)
  values (v_huis, p_datum, p_data, now())
  on conflict (huis, datum) do update set data = excluded.data, bijgewerkt = now();
end $$;

-- Accounts beheren (alleen opdrachtgever)
create or replace function public.sm_gebruikers(p_token text)
returns json language sql security definer set search_path = public as $$
  select coalesce(json_agg(json_build_object('naam', g.weergave, 'rol', g.rol) order by g.rol, g.weergave), '[]'::json)
  from schoonmaak_gebruikers g
  where g.huis = (select huis from schoonmaak_gebruikers where token = p_token and rol = 'owner');
$$;

create or replace function public.sm_gebruiker_opslaan(p_token text, p_naam text, p_ww text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v_huis text; b schoonmaak_gebruikers;
begin
  select huis into v_huis from schoonmaak_gebruikers where token = p_token and rol = 'owner';
  if v_huis is null then return json_build_object('fout', 'Alleen de opdrachtgever kan accounts beheren.'); end if;
  if length(trim(p_naam)) < 2 then return json_build_object('fout', 'Kies een naam van minstens 2 letters.'); end if;
  if length(p_ww) < 4 then return json_build_object('fout', 'Kies een wachtwoord van minstens 4 tekens.'); end if;
  select * into b from schoonmaak_gebruikers where naam = lower(trim(p_naam));
  if found and b.huis <> v_huis then return json_build_object('fout', 'Deze naam is al in gebruik. Kies een andere.'); end if;
  if found and b.rol = 'owner' then return json_build_object('fout', 'Dit is een opdrachtgever-account.'); end if;
  insert into schoonmaak_gebruikers (naam, weergave, huis, rol, hash, token)
  values (lower(trim(p_naam)), trim(p_naam), v_huis, 'clean', crypt(p_ww, gen_salt('bf')), encode(gen_random_bytes(24), 'hex'))
  on conflict (naam) do update set hash = excluded.hash, token = excluded.token, weergave = excluded.weergave,
                                   fouten = 0, geblokkeerd_tot = null;
  return json_build_object('ok', true);
end $$;

create or replace function public.sm_gebruiker_weg(p_token text, p_naam text)
returns void language sql security definer set search_path = public as $$
  delete from schoonmaak_gebruikers
  where naam = lower(trim(p_naam)) and rol = 'clean'
    and huis = (select huis from schoonmaak_gebruikers where token = p_token and rol = 'owner');
$$;

-- De app (zonder Supabase-login) mag alleen deze functies aanroepen
grant execute on function public.sm_maak_huis(text, text), public.sm_login(text, text),
  public.sm_lees(text), public.sm_schrijf(text, date, jsonb), public.sm_gebruikers(text),
  public.sm_gebruiker_opslaan(text, text, text), public.sm_gebruiker_weg(text, text) to anon, authenticated;
