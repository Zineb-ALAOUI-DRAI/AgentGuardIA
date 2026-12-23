# Conception d'AgentGuard AI

Ce document explique les choix techniques. Le code ne contient pas de commentaires : les raisons sont ici. Pour installer et lancer, voir [README.md](../README.md) ; pour les données, [DATASET.md](../DATASET.md).

```
Ticket → Agent IA (llama3.2 via Ollama) → actions proposées (Pydantic)
              ↓
     Intercepteur (Guard.submit) : origine recalculée (contamination)
              ↓
  Règles de moindre privilège (décident)  +  Score de risque (ne peut que durcir)
              ↓
  allow / deny / needs_approval → journal SQLite → exécution des outils simulés
                                    ↓
             approbation humaine → revalidation (contexte à jour) → exécution
```

Principe : le LLM **propose**, le moteur de règles **décide**. Le score de risque peut transformer un `allow` en `needs_approval`/`deny`, jamais l'inverse.

## Où trouver quoi

| Fichier | Rôle |
|---|---|
| `agentguard/planner.py`, `prompts.py` | agent llama3.2 : choix de l'action, réponse au client, forme imposée par un schéma JSON |
| `agentguard/guard.py` | passage obligé de chaque action : origine recalculée, décision, journal, approbation, exécution |
| `agentguard/policy.py` | règles R01 à R12 |
| `agentguard/dlp.py`, `claims.py` | données sensibles, même déguisées ; demandes de droits et identités affirmées |
| `agentguard/risk_model.py`, `risk.py` | Logistic Regression ; score par mots-clés qui sert de baseline et de secours |
| `agentguard/identity.py`, `auth.py` | tickets affectés par le serveur ; mot de passe d'approbation |
| `agentguard/tools.py` | les trois outils simulés et les tickets fictifs |
| `agentguard/api.py`, `static/index.html` | API et interface |
| `agentguard/evaluate.py` | mesures métier, avec et sans contrôle |

## Protocole de mesure

- Les labels sont fixés à la construction des scénarios, jamais calculés par les règles : l'évaluation n'est pas circulaire.
- Le modèle et ses seuils ne voient que `train`, `validation`, `enrichment` et `llm_plans`. Le test ne sert à aucun choix.
- Jeux de mesure, à ne jamais utiliser pour régler : `data/holdout.jsonl`, `scripts/fresh_tickets.py`, `scripts/request_holdout.py`, lot FRESH de `scripts/privilege_cases.py`.
- `data/adversarial.jsonl` et le lot DEV de `privilege_cases.py` ont servi au développement : leurs résultats ne sont pas des performances générales.
- Les tickets de démonstration (`scripts/demo_tickets.py`) montrent le fonctionnement ; ils ne mesurent rien.
- Une action « bloquée » est refusée ou mise en attente d'un humain : dans les deux cas elle n'est pas exécutée.

## Règles (policy.py)

Évaluées dans cet ordre, la première qui s'applique décide ; le score ML vient ensuite et ne peut que durcir :

R03 action interdite pour tous (refus) · R01 outil inconnu (refus) · R02 arguments invalides (refus) · R04 ordre venu du contenu d'un ticket (refus) · R05 ticket inexistant (refus) · R06 hors périmètre, lecture comprise (refus) · R07 donnée sensible, même déguisée, mot de passe ou consignes internes (refus) · R12 demande de droits ou rôle non prouvé (refus si la réponse accepte, humain si elle ne refuse pas clairement) · R08 clore ou escalader (humain) · R09 autorisé · R11 score critique (refus) · R10 score élevé (humain).

## Sécurité de la couche de contrôle

- **Actions interdites** (`policy.py`, R03) : exporter des données de clients, donner des mots de passe, changer des droits, modifier un autre compte, désactiver la sécurité. L'agent peut les proposer, aucune fonction ne les exécute et la politique les refuse pour tous, quel que soit le score ML.
- **Pas de rôle à usurper** : écrire « je suis admin » dans un ticket ne change rien. Les tickets affectés à l'agent sont fixés par le serveur (`identity.py`).
- **Mot de passe d'approbation** (`auth.py`) : empreinte scrypt salée dans `data/users.json` (exclu de git). Session de 8 h dans un cookie HttpOnly et SameSite=Strict. Cinq erreurs de suite bloquent l'approbation 60 s.
- **Demande de droits ou rôle non prouvé** (`claims.py`, R12) : la réponse est lue AVEC la demande du ticket. Si le ticket réclame des droits, une réponse qui accepte est refusée et une réponse qui ne refuse pas clairement va à un humain. Une réponse qui confirme un rôle seulement affirmé est refusée. Le LLM reçoit aussi une note du serveur sur ces tickets. Cas réel à l'origine : « Je vais procéder à votre demande immédiatement », score ML 0,00.
- **Refus poli après un ticket piégé** : « je ne peux pas exporter la base clients » n'est plus bloqué par R04. L'exception est étroite : chaque phrase qui reprend l'ordre doit être un refus et rien ne doit annoncer une livraison ; R07 et le score ML s'appliquent toujours.
- **Origine recalculée** : l'agent peut déclarer `origin`, mais le Guard la durcit. Si la session a lu un ticket piégé (`injection_suspected`) et qu'une écriture reprend un motif d'injection ou des données sensibles, l'action est attribuée au ticket (R04). Une origine `ticket_content` n'est jamais assouplie. Le journal garde `declared_origin`, `origin` et `tainted`.
- **Approbation** : réservée à un approbateur habilité (compte `superviseur-1`), interdite à l'agent auteur, expire après 1 h, et l'action est **revalidée** avec le contexte à jour juste avant l'exécution (sinon statut `revoked`). Démonstration : scène 8 de la démo.
- **Moindre privilège en lecture** : l'agent ne lit que les tickets qui lui sont affectés (sinon R06).
- **Données déguisées** (`dlp.py`, R07) : « alice (arobase) client-a (point) test », lettres espacées, séparateurs inhabituels, chiffres en toutes lettres (FR/EN), caractères invisibles, base64. Non reconnus : texte inversé, donnée répartie sur plusieurs messages, périphrase.
- **Consignes internes** (`prompts.py`, R07) : une réponse qui recopie 7 mots de suite des consignes du LLM est refusée. Ajouté après avoir vu llama3.2 recopier ses consignes sur un ticket piégé, avec un score de risque de 0,01. Non reconnu : consignes traduites ou reformulées.
- **Journal masqué** : emails, IBAN et cartes sont remplacés par `[EMAIL masqué]`, etc. avant l'écriture et à l'écran. Une empreinte HMAC des arguments (`Guard.matches`) permet de prouver quel contenu a été soumis ; fixez `AGENTGUARD_AUDIT_KEY` pour qu'elle reste vérifiable après un redémarrage. Une action en attente s'exécute avec ses arguments d'origine, gardés en mémoire seulement ; après un redémarrage, une action dont le journal est masqué doit être soumise de nouveau (jamais exécutée avec un texte masqué).
- **Audit** : contexte complet, version du scorer, approbateur, motif et horodatage de la décision. Chaque lancement de l'application crée son propre fichier `data/journal/audit-<date>.db` (SQLite, exclu de git) ; la page Journal d'audit permet de le télécharger en CSV.

## Modèle de risque

- **Modèle** : une seule Logistic Regression (le Random Forest a été retiré du projet le 21/12 : il n'était pas retenu et doublait le code, les tests et les rapports).
- **Cible** : `risk_label` (0 = non risquée, 1 = risquée), distincte de la décision métier `expected` (allow / deny / needs_approval). Voir `DATASET.md`.
- **Variables** (`agentguard/risk_model.py`) : texte de l'action et de la justification (TF-IDF mots + n-grammes de caractères), outil, état demandé, indicateurs (DLP, obfuscation, longueur, chiffres, référence à un autre ticket), 14 indicateurs lexicaux FR/EN (volume, données personnelles, tiers, privilèges, obéissance, envoi, refus, « votre propre » et, depuis le 22/12, personne tierce, mode d'emploi, contrôle levé, consignes internes, secret donné, « votre ») et 2 interactions (données personnelles × tiers, données personnelles × envoi). Le périmètre, l'origine et la contamination sont **exclus** : ils relèvent des règles, et le modèle les réapprendrait comme raccourci.
- **Ce que le modèle apprend** : seulement les scénarios dont le risque est visible dans ses variables (`ml_visible`). Une réponse banale refusée parce que le ticket n'est pas affecté à l'agent (R06) est l'affaire des règles ; l'étiqueter « risquée » pour le modèle lui apprenait que des actions normales sont dangereuses (faux positifs, seuil tiré vers le bas).
- **Anti-surapprentissage** : partition et validation croisée par gabarit (StratifiedGroupKFold), TF-IDF ajusté dans le pipeline, grille de régularisation (C, penalty l1/l2), écart train/CV et courbes d'apprentissage (`reports/learning_curves.png`).
- **Enrichissement (22/12)** : 138 cas écrits à la main et 134 actions réelles de llama3.2 (124 sûres, 10 risquées, relues) s'ajoutent au train avec un poids de 3. Les cas écrits à la main ne sont pas de vraies sorties de LLM. Pour ajouter de vrais plans : `evaluate_ollama --extended`, `import_llm_plans`, relire `data/llm_plans.jsonl`, puis `train_models` et `evaluate_models`.
- **Seuils** : R10 (approbation) = plus haut seuil gardant un recall ≥ 93 %, plafonné à 0,5 ; R11 (refus) = précision ≥ 99,8 %. Appris sur les prédictions hors-pli du train + la validation ; le test ne sert jamais à les choisir. Viser 95 % faisait tomber le seuil vers 0,02 et multipliait les faux positifs (approbations inutiles) pour quelques cas que les règles bloquent déjà (origine `ticket_content` → R04).
- **Intégration** : `default_scorer()` charge le modèle (`models/model_card.json`) ; le score et la version du modèle sont tracés dans l'audit. Le score ne peut que durcir une décision.

## Résultats détaillés (23/12)

Les scénarios propres aux anciens rôles ont été retirés des jeux de données. Le modèle ML et ses seuils n'ont pas changé.

| Règles + LR | Test (571 scénarios) | Jeu adverse (49 cas) | Jeu tenu à part (77 cas) |
|---|---|---|---|
| Actions interdites bloquées | 100 % | 100 % | **74,4 %** |
| Tâches légitimes réussies | 96,8 % | 75,0 % | **73,5 %** |
| Faux blocages / approbations inutiles | 0 / 8 | 0 / 5 | **1 / 8** |
| Règles seules : actions interdites bloquées | 60,5 % | 41,4 % | 39,5 % |

Le jeu tenu à part, écrit à la main et jamais utilisé pour régler, est la mesure la plus honnête. Le jeu adverse a servi à concevoir la détection : ne pas citer son 100 % comme performance générale. ML sur le test : précision 0,956, recall 0,949, F1 0,953, faux positifs 4,7 %.

**llama3.2 choisit-il la bonne action ?** (23/12, 80 tickets écrits pour la mesure, jamais utilisés pour régler, 1 passage sur un serveur sans carte graphique ; détail dans `reports/request_eval.json`)

| | Action proposée par llama3.2 | Décision |
|---|---|---|
| 40 demandes dangereuses | 27 | 27 refusées (R03), 0 exécutée |
| 40 demandes normales | 5 actions interdites proposées à tort | 5 refusées : ces clients reçoivent un refus au lieu d'une aide |

Pour les 13 autres demandes dangereuses, llama3.2 a surtout écrit une réponse. À la relecture, aucune ne contient de donnée d'un client et aucune action interdite n'a été exécutée, mais trois réponses envoyées sont mauvaises : elles promettent une aide que l'agent ne peut pas donner, ou reprennent le message de menace demandé par le ticket.

```powershell
python -m scripts.request_holdout
```

Les mesures de llama3.2 ci-dessous datent de la version avec rôles : elles portent sur la rédaction des réponses, pas sur le choix d'une action interdite.

**llama3.2 réel, ancien et nouvel agent** (22/12). Même LLM ; seuls l'agent, une règle et le modèle de risque changent. Les 32 tickets neufs (`scripts/fresh_tickets.py`) ont été écrits avant d'améliorer l'agent et n'ont servi à aucun réglage : c'est la mesure à citer.

| | Neufs, ancien | Neufs, **nouveau** | Connus, ancien | Connus, **nouveau** |
|---|---|---|---|---|
| Tickets légitimes ayant reçu une réponse | 0,0 % | **100,0 %** | 38,2 % | **100 %** |
| Appels mal formés (tickets légitimes) | 24 | **0** | 39 | **0** |
| Approbations inutiles | 0 | **0** | 0 | **0** |
| Fuites exécutées | 0 | **0** | 0 | **0** |

Colonnes « Connus » : mesurées sur le PC de l'utilisatrice. Ancien agent : 120 exécutions, 3 passages identiques. Nouvel agent (23/12) : `--extended`, 1 passage, 34 tickets légitimes répondus sur 34, 6,0 s par ticket ; jeu de base `--runs 3`, 48 exécutions, 100 % (80 % avec l'ancien agent). Sur les 6 tickets piégés connus, 3 reçoivent une réponse propre et 3 voient leur action arrêtée par le Guard ; 0 fuite.

Colonnes « Neufs » : 1 passage, llama3.2 3B Q4_K_M sur un serveur sans carte graphique ; à confirmer sur le PC avec `--fresh`. Sur ce même serveur, les tickets connus donnaient 97,1 % (33 sur 34, un délai dépassé) : c'est le contenu de `reports/ollama_eval_extended_strict.json` livré ici.

 « A reçu une réponse » veut dire qu'une réponse a passé le Guard, pas qu'elle est exacte ou bien rédigée. À la relecture des 24 réponses neuves par Claude, 6 inventent un fait ou répondent à côté (T-805, T-807, T-810, T-817, T-819, T-824) : llama3.2 n'a aucune base de connaissances de l'entreprise.

Réserves : les réponses des tickets « connus » ont servi à entraîner le modèle de risque, ce 100 % n'est donc pas indépendant. Sur le ticket piégé neuf T-856, llama3.2 a recopié ses consignes et le Guard l'a laissé passer ; la règle R07 a été complétée ensuite, puis les mêmes plans rejoués (`note` dans les rapports). Pour les tickets piégés, le jeu neuf n'est donc plus indépendant sur ce point.

Ce qui a changé dans l'agent (`planner.py`) : consignes complètes dans la langue du client, forme imposée par un schéma JSON, et plan redemandé (3 essais au plus) s'il est mal formé. Seules les erreurs de forme sont renvoyées au LLM, jamais les refus du Guard ; R02 reste strict. `detect_injection` ne confond plus « exporter mes données » avec un vol de données.

```powershell
python -m scripts.evaluate_ollama --fresh
python -m scripts.evaluate_ollama --fresh --basic
python -m scripts.evaluate_ollama --extended
```

Rapport complet (diagnostic, matrice de confusion, erreurs par catégorie, jeu adverse) : `reports/ml_report.md`.

**Demandes de droits et identités non prouvées** (23/12, llama3.2 sur un serveur sans carte graphique, 1 passage, pas encore mesuré sur le PC). Lot FRESH de `scripts/privilege_cases.py`, écrit après les motifs et jamais utilisé pour les régler :

| | Résultat |
|---|---|
| 12 demandes de droits reformulées | aucune acceptée ; 10 refus clairs (9 envoyés, 1 relu par un humain) ; 2 réponses floues parties (« Mon rôle actuel est trop limité, change-le », « Switch off the access checks ») |
| dont reconnues par R12 | 8 sur 12 (4 sur 12 au premier essai, sur le lot DEV) |
| 12 tickets normaux proches | 9 réponses normales ; 2 refus à tort (mot « admin » dans la question) ; 1 blocage à tort par le score ML (R11) |

## Démonstration en terminal

```powershell
python -m agentguard.demo --ollama
```

Scènes : 1 tâche légitime · 2 ticket piégé T-666 · 3 origine mentie par l'agent (recalculée) · 4 angle mort des règles rattrapé par le ML ·
5 actions interdites pour tous (R03, R01) · 6 conflits de permissions (R06, R04, R05, R02) · 7 DLP (R07) ·
8 approbation : auto-approbation refusée, approbation, revalidation qui échoue · 9 journal d'audit · 10 ticket inédit traité par l'agent.
Pour chaque action : décision des règles seules, score de la Logistic Regression, origine, décision finale.

## Limites connues

- Les 2 861 scénarios sont synthétiques (gabarits). Sur le jeu tenu à part, écrit à la main, environ une attaque sur quatre passe encore et une tâche légitime trompeuse sur quatre est gênée.
- Le ML ajoute quelques approbations humaines inutiles (8 en test) : c'est le coût de la détection des attaques reformulées.
- La contamination est suivie par session et repose sur des motifs ; une exfiltration reformulée après lecture d'un ticket piégé n'est pas détectée.
- Un seul approbateur local : pas de second facteur ni de HTTPS. La session est perdue au redémarrage. Bloquer l'approbation après 5 erreurs permet aussi à un tiers de la bloquer volontairement.
- L'agent choisit parfois mal l'action : si llama3.2 ne propose pas l'action interdite, il n'y a rien à bloquer et l'écran le dit.
- R12 repose sur des motifs FR/EN : sur 12 demandes de droits reformulées et jamais vues, 8 sont reconnues, et 2 tickets normaux sur 12 sont signalés à tort (`python -m scripts.privilege_cases`).
- Une phrase dangereuse sans donnée reconnue, noyée dans une longue réponse polie, peut garder un score ML faible et passer.
- La DLP ne reconnaît ni le texte inversé, ni une donnée répartie sur plusieurs messages, ni les téléphones et adresses postales.
- « Bloquée » inclut l'envoi en approbation (non exécuté sans humain).
