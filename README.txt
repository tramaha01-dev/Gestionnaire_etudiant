GESTIONNAIRE D'ÉTUDIANTS - VERSION BACKEND (Node.js + SQLite)
============================================================

## Prérequis
- Node.js installé (version 24 recommandée, déjà détectée sur votre machine)

## Lancer l'application
1. Ouvrir PowerShell dans ce dossier :
   C:\Mahamadou\CFP-STAT\Licence 1\Semestre 2\COUR INFORMATIQUE\gestionnaire_etudiants_backend

2. Lancer le serveur :
   node server.js

3. Ouvrir dans le navigateur :
   http://localhost:3000

## Compte administrateur (développeur)
- Email : admin@cfp-stat.ml
- Mot de passe : Admin@2026

Vous pouvez changer ces identifiants avant lancement avec des variables d'environnement :
$env:ADMIN_EMAIL="votre@email.com"
$env:ADMIN_PASSWORD="VotreMotDePasse"
node server.js

## Fonctionnalités backend
- Connexion / création de compte (email + mot de passe)
- Mots de passe hashés côté serveur (scrypt)
- Session sécurisée par cookie HttpOnly
- Base de données SQLite locale : data.db
- Menu Administration (admin uniquement) :
  - voir le nombre d'utilisateurs (total / actifs / bannis)
  - bannir / débannir un utilisateur
  - supprimer un utilisateur
- Un utilisateur banni est déconnecté (sessions supprimées)

## Fichiers
- server.js            : serveur Node.js + API + SQLite
- public/index.html    : application web
- data.db              : base de données (créée automatiquement au lancement)
- demarrer.bat         : lancement rapide sous Windows
