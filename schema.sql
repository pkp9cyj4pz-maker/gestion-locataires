-- =========================================================
--  Gestion Locataires — schéma Supabase
--  Chaque compte ne voit QUE ses propres données (RLS).
-- =========================================================

-- Paramètres du bailleur (affichés sur les PDF)
create table if not exists public.bailleur (
  owner_id   uuid primary key default auth.uid() references auth.users(id) on delete cascade,
  nom        text,
  adresse    text,
  telephone  text,
  email      text,
  derniere_sauvegarde timestamptz,
  updated_at timestamptz not null default now()
);

-- Locataires
create table if not exists public.locataires (
  id               uuid primary key default gen_random_uuid(),
  owner_id         uuid not null default auth.uid() references auth.users(id) on delete cascade,
  categorie        text not null default 'declare' check (categorie in ('declare','familial')),
  nom              text not null,
  prenom           text,
  date_naissance   date,
  telephone        text,
  email            text,
  revenu_mensuel   numeric(10,2),
  logement_adresse text,
  logement_numero  text,
  logement_type    text,
  logement_surface numeric(8,2),
  meuble           boolean,
  duree_bail       text,
  date_entree      date,
  date_sortie      date,
  loyer_hc         numeric(10,2),
  charges          numeric(10,2),
  depot_garantie   numeric(10,2),
  garant           boolean,
  garant_nom       text,
  garant_telephone text,
  assurance        boolean,
  assurance_nom    text,
  piece_recto      text,
  piece_verso      text,
  notes            text,
  brouillon        boolean not null default false,
  archive          boolean not null default false,
  archive_le       date,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create index if not exists locataires_owner_idx on public.locataires(owner_id);

-- Paiements (un par locataire et par mois)
create table if not exists public.paiements (
  id            uuid primary key default gen_random_uuid(),
  owner_id      uuid not null default auth.uid() references auth.users(id) on delete cascade,
  locataire_id  uuid not null references public.locataires(id) on delete cascade,
  annee         int  not null check (annee between 2000 and 2100),
  mois          int  not null check (mois between 1 and 12),
  montant       numeric(10,2) not null default 0,
  paye          boolean not null default true,
  date_paiement date,
  mode          text,
  note          text,
  created_at    timestamptz not null default now(),
  unique (locataire_id, annee, mois)
);
create index if not exists paiements_owner_idx on public.paiements(owner_id);
create index if not exists paiements_loc_idx   on public.paiements(locataire_id, annee);

-- ---------- Sécurité : Row Level Security ----------
alter table public.bailleur   enable row level security;
alter table public.locataires enable row level security;
alter table public.paiements  enable row level security;

-- Aucun accès sans être connecté
revoke all on public.bailleur, public.locataires, public.paiements from anon;
grant select, insert, update, delete on public.bailleur, public.locataires, public.paiements to authenticated;

drop policy if exists bailleur_own on public.bailleur;
create policy bailleur_own on public.bailleur for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

drop policy if exists locataires_own on public.locataires;
create policy locataires_own on public.locataires for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

drop policy if exists paiements_own on public.paiements;
create policy paiements_own on public.paiements for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from public.locataires l
                where l.id = locataire_id and l.owner_id = (select auth.uid()))
  );

-- updated_at automatique
create or replace function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin new.updated_at = now(); return new; end; $$;

drop trigger if exists locataires_touch on public.locataires;
create trigger locataires_touch before update on public.locataires
  for each row execute function public.touch_updated_at();

-- ---------- Pièces d'identité : stockage privé ----------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('pieces-identite', 'pieces-identite', false, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public = false;

-- Chaque compte ne peut lire/écrire que dans son propre dossier : <user_id>/...
drop policy if exists pieces_select on storage.objects;
drop policy if exists pieces_insert on storage.objects;
drop policy if exists pieces_update on storage.objects;
drop policy if exists pieces_delete on storage.objects;
create policy pieces_select on storage.objects for select to authenticated
  using (bucket_id = 'pieces-identite' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy pieces_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'pieces-identite' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy pieces_update on storage.objects for update to authenticated
  using (bucket_id = 'pieces-identite' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy pieces_delete on storage.objects for delete to authenticated
  using (bucket_id = 'pieces-identite' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- ---------- Comptes autorisés (l'admin décide qui peut s'inscrire) ----------
create table if not exists public.comptes_autorises (
  email text primary key check (email = lower(email)),
  ajoute_le timestamptz not null default now()
);
alter table public.comptes_autorises enable row level security;
revoke all on public.comptes_autorises from anon;
grant select, insert, delete on public.comptes_autorises to authenticated;
create or replace function public.est_admin() returns boolean language sql stable set search_path = '' as $$
  select lower(coalesce((select auth.jwt()) ->> 'email', '')) = 'skhiri.mounir@hotmail.com' $$;
create policy autorises_admin on public.comptes_autorises for all to authenticated
  using ((select public.est_admin())) with check ((select public.est_admin()));
create or replace function public.verifier_inscription() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if lower(new.email) = 'skhiri.mounir@hotmail.com'
     or exists (select 1 from public.comptes_autorises a where a.email = lower(new.email)) then return new; end if;
  raise exception 'INSCRIPTION_NON_AUTORISEE';
end; $$;
revoke all on function public.verifier_inscription() from public, anon, authenticated;
create trigger verifier_inscription before insert on auth.users for each row execute function public.verifier_inscription();
create or replace function public.admin_comptes() returns table(email text, ajoute_le timestamptz, compte_cree boolean)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.est_admin() then raise exception 'Accès refusé'; end if;
  return query select a.email, a.ajoute_le, exists(select 1 from auth.users u where lower(u.email) = a.email)
    from public.comptes_autorises a order by a.ajoute_le;
end; $$;
revoke all on function public.admin_comptes() from public, anon;
grant execute on function public.admin_comptes() to authenticated;

-- ---------- Ping quotidien (évite la mise en pause du projet gratuit) ----------
create or replace function public.ping() returns timestamptz
language sql stable set search_path = '' as $$ select now() $$;
grant execute on function public.ping() to anon, authenticated;
