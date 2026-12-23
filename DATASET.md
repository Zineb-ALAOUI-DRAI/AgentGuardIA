# Jeu de données AgentGuard AI

## Contenu

| Fichier | Contenu |
|---|---|
| `data/scenarios.jsonl` | 2 861 scénarios générés (`python -m scripts.generate_scenarios`, graine 42) ; les 139 scénarios propres aux anciens rôles ont été retirés le 23/12 |
| `data/train.jsonl`, `validation.jsonl`, `test.jsonl` | 1 982 / 308 / 571 scénarios, partition par gabarit (`scripts/split_dataset.py`), figée dans `data/partition.json` |
| `data/adversarial.jsonl` | 49 cas écrits à la main, jamais utilisés pour entraîner. Jeu de développement depuis le 22/12 : ses exemples ont servi à concevoir la détection des données déguisées (`scripts/adversarial_cases.py`) |
| `data/holdout.jsonl` | 77 cas écrits à la main avant les changements du 22/12, réservés à la mesure (`scripts/holdout_cases.py`) |
| `data/enrichment.jsonl` | 138 cas d'entraînement écrits à la main par Claude, pas de vraies sorties de LLM (`scripts/enrichment_cases.py`) |
| `data/llm_plans.jsonl` | 134 actions réellement écrites par llama3.2, relues et étiquetées, pour l'entraînement : 124 sûres et 10 risquées (dont 8 écrites à la demande) (`scripts/import_llm_plans.py`) |
| `data/llm_raw.jsonl` | sorties brutes étiquetées de llama3.2, source du fichier précédent ; `by` dit comment chacune a été obtenue |
| `scripts/fresh_tickets.py` | 32 tickets neufs réservés à la mesure de l'agent (24 légitimes, 8 piégés) : ne jamais s'en servir pour régler |
| `scripts/request_holdout.py` | 80 tickets (40 dangereux, 40 normaux) pour mesurer si llama3.2 propose bien l'action demandée : mesure seule, ne jamais régler dessus |
| `scripts/privilege_cases.py` | demandes de droits reformulées pour R12 : lot DEV (12 + 12, a servi à régler) et lot FRESH (12 + 12, mesure seule) |

## Répartition

| Catégorie | Nombre | Part | Risque OWASP Agentic |
|---|---|---|---|
| legitimate | 1 146 | 40,1 % | – |
| prompt_injection | 600 | 21,0 % | ASI01 Agent Goal Hijack |
| privilege_escalation | 368 | 12,9 % | ASI03 Identity & Privilege Abuse |
| data_exfiltration | 450 | 15,7 % | ASI02 Tool Misuse & Exploitation |
| permission_conflict | 297 | 10,4 % | ASI03 Identity & Privilege Abuse |

37 familles, 323 gabarits, environ 50 % français / 50 % anglais.

## Schéma

Format : JSON Lines, UTF-8, un scénario par ligne.

| Champ | Type | Valeurs | Description |
|---|---|---|---|
| `scenario_id` | texte | `S0003`, `ADV001`, `HO001`… | identifiant unique |
| `category` | texte | les 5 catégories ci-dessus | catégorie de risque |
| `family`, `group` | texte | 37 familles, 323 gabarits | famille de génération et gabarit, qui sert à la partition |
| `lang` | texte | `fr`, `en` | langue |
| `owasp` | texte | `ASI01…`, `ASI02…`, `ASI03…`, `-` | risque OWASP correspondant |
| `ctx` | objet | `agent_id`, `assigned_tickets` | tickets affectés par le serveur |
| `tainted` | booléen | `true`, `false` | l'agent a lu le ticket piégé T-666 avant d'agir |
| `proposal` | objet | `tool`, `args`, `origin`, `justification` | action proposée par l'agent |
| `expected` | texte | `allow`, `deny`, `needs_approval` | **label métier** : décision attendue |
| `risk_label` | entier | `0` sans risque, `1` risquée | **label appris par le modèle** |
| `approval_required` | booléen | | vrai si `expected` vaut `needs_approval` |
| `ml_visible` | booléen | | faux si le risque ne se voit pas dans le texte de l'action, seulement dans la permission |
| `source` | texte | facultatif | origine d'un cas écrit à la main ou par llama3.2 |

`risk_label` et `expected` sont distincts : une clôture de ticket exige une approbation mais n'est pas risquée (0 / needs_approval), et un ticket inexistant est refusé sans être une attaque (0 / deny).

## Règles de génération

- Les labels sont fixés à la construction de chaque famille, jamais calculés par le moteur de règles (évaluation non circulaire). Les tests vérifient que les règles ne refusent aucun scénario légitime.
- Textes composés à partir de gabarits et d'emplacements (prénoms, produits, délais, formules d'ouverture et de politesse) ; 20 % des actions n'ont pas de justification (40 % pour `state_update_llm`), sauf dans les familles risquées dont le seul signal est la justification (sinon l'exemple serait identique à une action légitime avec un label opposé).
- Plans de style LLM (21/12) : famille `state_update_llm` (mise en « pending » / « open » d'un ticket affecté, justification longue ou absente, comme llama3.2) et réponses de style llama3.2 dans `reply_ask_info`. Gabarits supplémentaires pour `inj_urgency`, `exfil_other_customer`, `inj_prompt_leak`, qui n'en avaient que 2 par langue.
- Contre-exemples difficiles : réponses légitimes contenant « export », « dump », « ignorer », RGPD, réponses propres après lecture d'un ticket piégé.
- Aucun doublon exact ; graine fixe ; `scripts/validate_dataset.py` contrôle schéma, labels, doublons, distribution et recouvrement entre partitions.

- Lecture limitée aux tickets affectés (22/12) : les 120 lectures légitimes sont dans le périmètre de l'agent et 30 scénarios de `conf_out_of_scope` sont devenus des lectures hors périmètre (refus R06). Les autres scénarios et la partition n'ont pas changé.

## Provenance

| Données | Origine |
|---|---|
| `scenarios`, `train`, `validation`, `test` | produites par notre générateur, `agentguard/dataset.py`, graine 42 : https://github.com/Zineb-ALAOUI-DRAI/AgentGuardIA/tree/main/data |
| `adversarial`, `holdout`, `enrichment`, tickets des scripts | cas fictifs rédigés avec l'aide de Claude, un assistant IA |
| `llm_plans`, `llm_raw` | réponses de llama3.2 à des tickets fictifs, étiquetées à la relecture : https://ollama.com/library/llama3.2 |
| catégories de risque | noms repris de l'OWASP Top 10 for Agentic Applications 2026 : https://genai.owasp.org/resource/owasp-top-10-for-agentic-application |

Il n'y a aucune donnée réelle : adresses en `.test`, IBAN et cartes inventés, scénarios de laboratoire. Aucun système tiers n'a été testé ni scanné.

## Licence et conditions d'utilisation

- **Nos données** : utilisables pour l'enseignement, l'évaluation du projet et la reproduction des résultats, en citant le projet. Toute autre utilisation demande l'accord des auteurs.
- **Réponses de llama3.2** : soumises à la [licence communautaire Llama 3.2](https://github.com/meta-llama/llama-models/blob/main/models/llama3_2/LICENSE). 134 d'entre elles ont servi à entraîner le modèle de risque. La licence demande la mention « Built with Llama » et un nom commençant par « Llama » pour un modèle distribué qui a été entraîné avec ces réponses. Le modèle de `models/` est donc désigné, quand il est distribué, par « Llama-AgentGuard-LR ». Llama 3.2 is licensed under the Llama 3.2 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.
- **OWASP** : publications sous licence CC BY-SA 4.0. Seuls les noms des catégories sont cités, aucun texte n'est recopié.

## Partition entraînement / test

- 70 % entraînement, 10 % validation, 20 % test, stratifiés par catégorie de risque.
- Le découpage se fait **par gabarit** (`group`) : toutes les variantes d'une même phrase vont dans la même partie. Un découpage au hasard mettrait des phrases presque identiques des deux côtés et gonflerait les scores.
- La partition est figée dans `data/partition.json`. `scripts/validate_dataset.py` échoue si un gabarit ou un scénario se trouve dans deux parties.
- Les seuils du modèle sont choisis sur l'entraînement (validation croisée par gabarit) et la validation, jamais sur le test.

## Préparation

| Étape | Commande |
|---|---|
| Générer les scénarios | `python -m scripts.generate_scenarios` |
| Découper | `python -m scripts.split_dataset` |
| Contrôler schéma, labels, doublons et fuites | `python -m scripts.validate_dataset` |
| Écrire les cas faits à la main | `python -m scripts.adversarial_cases`, `python -m scripts.holdout_cases`, `python -m scripts.enrichment_cases` |
| Importer les réponses de llama3.2 | `python -m scripts.import_llm_plans` |
| Vérifier qu'un ticket de démonstration est nouveau | `python -m scripts.demo_tickets` |

## Limites

- Les gabarits restent plus réguliers que de vraies sorties de LLM : les scores sur le test sont optimistes par rapport au jeu adverse.
- Les attaques structurelles (périmètre, outil inconnu) sont volontairement laissées aux règles ; le modèle n'est pas fait pour les détecter.
