# Gestion Locataires

Appli web privée pour gérer les fiches locataires, le suivi des loyers et l'export PDF pour le comptable.

## Fichiers
- `index.html` : l'appli entière (à héberger sur GitHub Pages)
- `manifest.json` : permet de l'ajouter à l'écran d'accueil du téléphone
- `schema.sql` : tables + sécurité (à exécuter une fois dans Supabase)

## Mise en route
1. Supabase : exécuter `schema.sql` dans le SQL Editor.
2. Dans `index.html`, remplir `SUPABASE_URL` et `SUPABASE_ANON_KEY` (Project Settings → API).
3. Supabase → Authentication → URL Configuration : mettre l'adresse GitHub Pages dans « Site URL » et « Redirect URLs ».
4. Publier le dossier sur GitHub Pages.
5. Créer les comptes, puis fermer les inscriptions :
   - `ALLOW_SIGNUP = false` dans `index.html`
   - Supabase → Authentication → Sign In / Providers → désactiver « Allow new users to sign up ».

## Sécurité
- Connexion e-mail + mot de passe (10 caractères minimum, lettres + chiffres).
- Row Level Security : chaque compte ne voit que ses propres données ; rien n'est lisible sans être connecté.
- Session conservée : on reste connecté jusqu'à « Se déconnecter » (réglable avec IDLE_LOGOUT_MIN).
- Page non indexée par les moteurs de recherche.

## Catégories
- **Déclaré** : inclus dans les PDF comptables.
- **Familial** : compté dans les revenus de l'appli, jamais exporté en PDF.
