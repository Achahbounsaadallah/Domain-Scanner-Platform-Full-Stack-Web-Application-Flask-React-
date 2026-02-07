# 🌐 Domain Scanner Platform

Une plateforme web full-stack développée durant mon **stage d’observation chez E-Market Solutions (EMS)**, permettant le **scan, l’analyse et la centralisation de données techniques et SEO liées aux noms de domaine**.

Ce projet a été réalisé en **binôme**, dans un cadre professionnel, avec pour objectif de répondre à un besoin réel en **analyse, sécurité et optimisation de la présence web**.

---

## 🚀 Fonctionnalités principales

- 🔎 Scan automatique des noms de domaine
- 📊 Collecte de données :
  - WHOIS (registrar, dates, statut)
  - Âge du domaine
  - Informations DNS & SSL
  - Analyse Email (SPF, DKIM, DMARC)
  - Réputation & risques (SEO, blacklist, sécurité)
- 👥 Authentification sécurisée avec **JWT**
- 🧑‍💼 Gestion des rôles (**Admin / User**)
- 📈 Tableau de bord interactif
- 🔍 Filtrage et visualisation claire des résultats
- 📂 Centralisation des données dans une base PostgreSQL

---

## 🧠 Objectifs du projet

- Centraliser les données techniques et SEO des domaines
- Automatiser la collecte via APIs & scripts Python
- Offrir une interface moderne et intuitive
- Mettre en pratique une **architecture full-stack moderne**
- Apprendre le travail collaboratif et la gestion de projet

---

## 🏗️ Architecture du projet

```text
Domain-Scanner/
│
├── backend/        # API Flask
│   ├── app/
│   ├── models/
│   ├── routes/
│   ├── services/
│   └── config/
│
├── frontend/       # React + Tailwind
│   ├── src/
│   ├── components/
│   ├── pages/
│   └── services/
│
└── README.md
