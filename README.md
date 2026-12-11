
# IoT-23 Big Data IDS

## Infrastructure Big Data pour l'analyse et la detection
## d'intrusions dans les reseaux IoT

Projet universitaire - Master 2 Big Data

---

## 1. Presentation du projet

Ce projet consiste a concevoir et implementer une
infrastructure Big Data pour le stockage, le traitement,
l'analyse et la detection d'intrusions dans les reseaux
Internet of Things (IoT).

Le projet exploite le dataset original IoT-23 et repose
sur une architecture combinant trois systemes NoSQL :

- MongoDB : stockage documentaire des flux reseau.
- Neo4j : representation des communications sous forme
  de graphes.
- Redis : stockage rapide des statistiques et
  agregations temporelles.

Deux modeles Random Forest sont developpes afin de
classifier les flux reseau en deux categories :

- Benign : trafic legitime.
- Malicious : trafic malveillant.

Un dashboard interactif Streamlit permet de visualiser
les donnees, les performances, les resultats du Machine
Learning et les rapports de validation.

---

## 2. Objectifs

- Nettoyer et normaliser les donnees IoT-23.
- Garantir la qualite et la tracabilite des donnees.
- Stocker les flux dans une architecture multi-bases.
- Representer les communications reseau par des graphes.
- Calculer des statistiques temporelles avec Redis.
- Construire des variables pour le Machine Learning.
- Developper des modeles de detection d'intrusions.
- Comparer les performances des modeles.
- Evaluer les performances des trois bases NoSQL.
- Etudier la scalabilite de l'infrastructure.
- Garantir la coherence et l'idempotence du pipeline.
- Securiser les connexions aux bases.
- Automatiser les principales etapes du traitement.
- Proposer un dashboard interactif.

---

## 3. Technologies utilisees

| Technologie | Utilisation |
|---|---|
| Python | Traitement et automatisation |
| Pandas | Nettoyage et manipulation des donnees |
| NumPy | Calcul numerique |
| MongoDB | Stockage documentaire |
| Neo4j | Stockage et analyse de graphes |
| Redis | Statistiques et cache |
| Docker | Conteneurisation |
| Docker Compose | Orchestration des services |
| Scikit-learn | Machine Learning |
| Joblib | Sauvegarde des modeles |
| Matplotlib | Visualisation |
| Plotly | Graphiques interactifs |
| Graphviz | Visualisation des graphes |
| Streamlit | Dashboard |
| Python-dotenv | Configuration des variables |
| Git et GitHub | Gestion des versions |

---

## 4. Architecture globale

```mermaid
flowchart TD
    A[Dataset original IoT-23]
    B[Nettoyage et validation Python]
    C[CSV nettoyes]
    D[MongoDB]
    E[Neo4j]
    F[Redis]
    G[Feature Engineering]
    H[Random Forest V1]
    I[Random Forest V2]
    J[Dashboard Streamlit]
    K[Tests et validation]
    L[Benchmarks et scalabilite]

    A --> B
    B --> C
    C --> D
    C --> E
    C --> F
    C --> G
    G --> H
    G --> I
    D --> J
    E --> J
    F --> J
    H --> J
    I --> J
    D --> K
    E --> K
    F --> K
    D --> L
    E --> L
    F --> L
    K --> J
    L --> J
```

Le CSV nettoye constitue la source commune des
importations et du Feature Engineering.

L'utilisation de plusieurs bases NoSQL permet
d'exploiter les avantages de chaque technologie.

---

## 5. Organisation du projet

```text
iot23-ids-pipeline/
|
|-- src/
|   |-- ingest_clean/
|   |   |-- clean_iot23.py
|   |
|   |-- mongo/
|   |   |-- load_to_mongo.py
|   |   |-- explore_mongo.py
|   |
|   |-- neo4j/
|   |   |-- build_graph.py
|   |
|   |-- redis/
|   |   |-- stream_cache.py
|   |
|   |-- ml/
|   |   |-- train_ids.py
|   |   |-- train_ids_v2.py
|   |
|   |-- dashboard/
|       |-- app.py
|       |-- validation_pages.py
|
|-- data/
|   |-- cleaned/
|
|-- models/
|-- reports/
|
|-- tests/
|   |-- test_pipeline.py
|
|-- benchmarks/
|   |-- benchmark_pipeline.py
|
|-- experiments/
|   |-- run_large_scale.py
|
|-- docker/
|   |-- docker-compose.yml
|
|-- .env
|-- .env.example
|-- .gitignore
|-- requirements.txt
|-- requirements-lock.txt
|-- run_pipeline.py
|-- README.md
```

Les fichiers de donnees, les modeles volumineux,
les sauvegardes et le fichier .env sont conserves
localement et ne doivent pas etre publies sur GitHub.

---

## 6. Dataset IoT-23

IoT-23 est un dataset de trafic reseau provenant
d'environnements IoT contenant du trafic legitime
et du trafic malveillant.

Source officielle :

https://www.stratosphereips.org/datasets-iot23

Le projet utilise des echantillons issus des
23 captures du dataset original.

### Dataset baseline

| Indicateur | Valeur |
|---|---:|
| Nombre de captures | 23 |
| Nombre de flux | 173 114 |
| Flux Benign | 36 586 |
| Flux Malicious | 136 528 |
| Part Malicious | 78,86 % |
| Part Benign | 21,14 % |

### Dataset grande echelle

| Indicateur | Valeur |
|---|---:|
| Nombre de captures | 23 |
| Nombre de flux | 746 662 |
| Flux Benign | 109 177 |
| Flux Malicious | 637 485 |
| Facteur de croissance | 4,31 |

Le dataset baseline utilise une limite de 10 000
lignes par capture.

Le dataset grande echelle utilise une limite de
50 000 lignes par capture.

Ces limites permettent d'evaluer l'infrastructure
avec les ressources materielles disponibles.

Les deux echantillons ne constituent pas la totalite
du dataset IoT-23.

---

## 7. Nettoyage et qualite des donnees

Le module de nettoyage assure :

- La lecture des fichiers Zeek conn.log.labeled.
- La normalisation des noms de colonnes.
- La conversion des variables numeriques.
- La gestion des valeurs manquantes.
- La validation des adresses IP.
- La normalisation des labels.
- La detection des lignes invalides.
- La gestion des doublons dans les blocs traites.
- La generation d'identifiants uniques.
- La conservation de la provenance des flux.
- La production de rapports de qualite.

Chaque flux possede un identifiant record_id
genere a partir de son fichier source et de
sa position dans ce fichier.

La colonne source_file permet de conserver
la tracabilite de chaque observation.

### Fichiers generes

- data/cleaned/iot23_full_clean.csv
- data/cleaned/iot23_large_clean.csv
- reports/quality_iot23.json
- reports/quality_large.json

Les tests de validation verifient notamment
l'unicite des identifiants du dataset baseline.

---

## 8. Installation du projet

### 8.1 Prerequis

- Python 3.11 ou 3.13 selon l'environnement.
- Docker Desktop.
- Git.
- Visual Studio Code recommande.
- Espace disque suffisant pour les donnees
  et les volumes Docker.

La compatibilite exacte des dependances entre
les versions de Python doit etre verifiee.

### 8.2 Cloner le repository

```powershell
git clone https://github.com/manelch2003/iot23-ids-pipeline.git
cd iot23-ids-pipeline
```

Si le repository est prive, un acces autorise
au repository est necessaire.

### 8.3 Creer un environnement virtuel

```powershell
python -m venv .venv
```

### 8.4 Activer l'environnement

Sous Windows PowerShell :

```powershell
.\.venv\Scripts\Activate.ps1
```

### 8.5 Installer les dependances

```powershell
python -m pip install -r requirements.txt
```

Verifier l'installation :

```powershell
python -m pip check
```

Le fichier requirements-lock.txt conserve les
versions installees dans l'environnement de
developpement de reference.

Son utilisation dans un autre environnement
necessite une verification de compatibilite.

---

## 9. Configuration securisee

Creer un fichier .env a partir du fichier exemple :

```powershell
Copy-Item .env.example .env
```

Configurer ensuite les variables suivantes :

```dotenv
MONGO_USER=admin
MONGO_PASSWORD=YOUR_MONGO_PASSWORD
MONGO_URI=mongodb://admin:YOUR_MONGO_PASSWORD@localhost:27018/?authSource=admin

NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=YOUR_NEO4J_PASSWORD

REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=YOUR_REDIS_PASSWORD
```

Remplacer les valeurs d'exemple par des mots
de passe forts et propres a chaque installation.

Si le mot de passe MongoDB contient des caracteres
reserves aux URI, il doit etre encode correctement
dans MONGO_URI.

Ne jamais publier le fichier .env sur GitHub.

Attention : modifier les variables d'initialisation
de MongoDB ou Neo4j ne modifie pas automatiquement
les mots de passe des bases deja initialisees.

---

## 10. Demarrage des services Docker

Depuis la racine du projet :

```powershell
docker compose --env-file .env -f docker/docker-compose.yml -p docker up -d
```

Verifier les conteneurs :

```powershell
docker ps
```

### Services disponibles

| Service | Adresse locale |
|---|---|
| MongoDB | localhost:27018 |
| Neo4j Browser | http://localhost:7474 |
| Neo4j Bolt | bolt://localhost:7687 |
| Redis | localhost:6379 |
| Streamlit | http://localhost:8501 |

Les ports des bases sont limites a localhost
dans la configuration Docker securisee.

### Verifier les connexions

```powershell
python run_pipeline.py --check-only
```

Resultat attendu :

```text
[OK] MongoDB
[OK] Neo4j
[OK] Redis
[OK] Les trois bases sont disponibles
```

### Arreter les services

```powershell
docker compose --env-file .env -f docker/docker-compose.yml -p docker stop
```

Ne pas utiliser docker compose down -v sur une
installation contenant des donnees a conserver.

---

## 11. Execution manuelle du pipeline

Toutes les commandes doivent etre executees
depuis la racine du projet.

### 11.1 Nettoyage baseline

Remplacer C:\chemin\iot_23_datasets_small
par le chemin reel du dataset original.

```powershell
python src/ingest_clean/clean_iot23.py --raw "C:\chemin\iot_23_datasets_small" --max-rows-per-file 10000 --output data/cleaned/iot23_full_clean.csv --report reports/quality_iot23.json
```

### 11.2 Ingestion MongoDB

```powershell
python src/mongo/load_to_mongo.py
```

### 11.3 Exploration MongoDB

```powershell
python src/mongo/explore_mongo.py
```

### 11.4 Construction du graphe Neo4j

```powershell
python src/neo4j/build_graph.py
```

### 11.5 Statistiques Redis

```powershell
python src/redis/stream_cache.py
```

### 11.6 Machine Learning V1

```powershell
python src/ml/train_ids.py
```

### 11.7 Machine Learning V2

```powershell
python src/ml/train_ids_v2.py
```

### 11.8 Nettoyage grande echelle

```powershell
python src/ingest_clean/clean_iot23.py --raw "C:\chemin\iot_23_datasets_small" --max-rows-per-file 50000 --output data/cleaned/iot23_large_clean.csv --report reports/quality_large.json
```

### 11.9 Experimentation grande echelle

```powershell
python experiments/run_large_scale.py
```

### 11.10 Tests

```powershell
python tests/test_pipeline.py
```

### 11.11 Benchmarks

```powershell
python benchmarks/benchmark_pipeline.py
```

Les benchmarks sont independants du pipeline
principal.

Ils utilisent des espaces de stockage dedies
afin de separer les mesures experimentales
des donnees principales.

---

## 12. Automatisation du pipeline

Le fichier run_pipeline.py centralise les principales
etapes du projet.

### Verifier les connexions

```powershell
python run_pipeline.py --check-only
```

### Verifier les volumes des trois bases

```powershell
python run_pipeline.py --verify-counts
```

### Executer les tests uniquement

```powershell
python run_pipeline.py --validate-only
```

### Simuler le pipeline sans execution

```powershell
python run_pipeline.py --ml --large --tests --dashboard --dry-run
```

### Executer le pipeline baseline

```powershell
python run_pipeline.py
```

### Pipeline avec Machine Learning

```powershell
python run_pipeline.py --ml --tests
```

### Pipeline grande echelle

```powershell
python run_pipeline.py --large --tests
```

### Pipeline complet depuis le dataset original

```powershell
python run_pipeline.py --clean --raw "C:\chemin\iot_23_datasets_small" --ml --large --tests --dashboard
```

L'execution complete est destinee a une installation
neuve ou compatible avec les fichiers sources.

En cas de changement du dataset, utiliser des espaces
de stockage dedies afin d'eviter de melanger des
observations provenant de configurations differentes.

### Lancer uniquement le dashboard

```powershell
python run_pipeline.py --dashboard-only
```

### Rapports automatiques

- reports/pipeline_execution.json
- reports/final_counts_validation.json
- reports/test_results.json

Le script controle les connexions, les codes de
retour, les volumes attendus et le rapport des tests.

Le mode de validation independant a ete execute
avec succes sur le poste de reference.

---

## 13. MongoDB

MongoDB assure le stockage documentaire des flux.

### Baseline

- Base : iot23_db
- Collection : network_flows
- Documents : 173 114

### Grande echelle

- Base : iot23_large_db
- Collection : network_flows
- Documents : 746 662

### Fonctionnalites

- Importation par lots.
- Stockage des attributs reseau.
- Indexation des identifiants.
- Indexation des labels.
- Indexation de la provenance.
- Requetes d'exploration.
- Agregations statistiques.
- Importation idempotente.

### Exemples de requetes mongosh

Selectionner la base :

```javascript
use iot23_db
```

Compter les documents :

```javascript
db.network_flows.countDocuments({})
```

Distribution des labels :

```javascript
db.network_flows.aggregate([
    {
        $group: {
            _id: "$label",
            total: { $sum: 1 }
        }
    },
    {
        $sort: { total: -1 }
    }
])
```

Nombre de flux par capture :

```javascript
db.network_flows.aggregate([
    {
        $group: {
            _id: "$source_file",
            total: { $sum: 1 }
        }
    },
    {
        $sort: { total: -1 }
    }
])
```

---

## 14. Neo4j

Neo4j permet de modeliser les communications reseau
sous forme de graphes.

### Modele de graphe

```text
(Host)-[:ORIGINATED]->(Flow)-[:DESTINED_TO]->(Host)
```

Les noeuds Host representent les adresses IP
observees dans les donnees.

Les noeuds Flow representent les flux reseau.

Une adresse IP ne correspond pas necessairement
a un appareil physique unique.

### Graphe baseline

| Indicateur | Valeur |
|---|---:|
| Noeuds Host | 109 849 |
| Noeuds Flow | 173 114 |
| Relations | 346 228 |

### Graphe grande echelle

| Indicateur | Valeur |
|---|---:|
| Noeuds LargeHost | 549 345 |
| Noeuds LargeFlow | 746 662 |
| Relations | 1 493 324 |

### Exemples de requetes Cypher

Nombre de flux :

```cypher
MATCH (f:Flow)
RETURN count(f) AS TotalFlows;
```

Nombre de hosts :

```cypher
MATCH (h:Host)
RETURN count(h) AS TotalHosts;
```

Visualisation des communications :

```cypher
MATCH p=(src:Host)-[:ORIGINATED]->(f:Flow)
        -[:DESTINED_TO]->(dst:Host)
RETURN p
LIMIT 30;
```

Distribution des labels :

```cypher
MATCH (f:Flow)
RETURN f.label AS Label, count(f) AS Total
ORDER BY Total DESC;
```

Visualisation des flux malveillants :

```cypher
MATCH p=(src:Host)-[:ORIGINATED]->(f:Flow)
        -[:DESTINED_TO]->(dst:Host)
WHERE f.label = 'Malicious'
RETURN p
LIMIT 30;
```

Verification grande echelle :

```cypher
MATCH (f:LargeFlow)
RETURN count(f) AS TotalFlows;
```

### Securisation et reconstruction

Le graphe a ete reconstruit dans un nouveau
volume Neo4j securise sur le poste de reference.

L'ancien volume et sa sauvegarde ont ete conserves.

Les volumes baseline et grande echelle ont ete
reconstruits avec les memes nombres de flux,
de hosts et de relations.

---

## 15. Redis

Redis permet de stocker et consulter rapidement
les statistiques calculees a partir des flux.

### Fonctionnalites

- Comptage global des flux.
- Distribution des labels.
- Statistiques par adresse IP.
- Identification des IP sources malveillantes.
- Agregations temporelles par heure.
- Statistiques par capture.
- Mesures du temps de lecture.

### Principales cles

```text
iot23:stats:total_flows
iot23:stats:labels
iot23:stats:ip_flows
iot23:stats:malicious_ips
iot23:stats:hourly
iot23:stats:hourly_malicious
iot23:stats:captures
iot23:stats:invalid_timestamps
```

Les donnees grande echelle utilisent
le prefixe suivant :

```text
iot23:large:
```

### Exemples de requetes Redis

Apres authentification dans redis-cli :

```redis
GET iot23:stats:total_flows
```

```redis
HGETALL iot23:stats:labels
```

```redis
HGETALL iot23:stats:hourly
```

```redis
GET iot23:large:total_flows
```

Les statistiques sont calculees a partir des
donnees historiques du dataset.

Le projet ne revendique pas une detection
reseau en temps reel.

---

## 16. Machine Learning

Le projet utilise Random Forest pour la
classification binaire des flux.

Les observations sont separees par capture
afin de limiter les fuites de donnees entre
les ensembles d'entrainement et de test.

### Repartition des donnees

| Ensemble | Captures | Flux |
|---|---:|---:|
| Entrainement | 18 | 138 454 |
| Test | 5 | 34 660 |
| Total | 23 | 173 114 |

### Version V1

La premiere version repose sur des variables
numeriques extraites des flux reseau.

Elle constitue le modele de reference.

### Version V2

La deuxieme version ajoute :

- Des variables derivees.
- Des attributs categoriels.
- Une preparation enrichie des donnees.
- Une optimisation des hyperparametres.
- Une validation croisee par groupes.

Les deux modeles sont compares sur le meme
ensemble de test.

### Comparaison des performances

| Metrique | V1 | V2 |
|---|---:|---:|
| Accuracy | 62,56 % | 62,63 % |
| Balanced accuracy | 63,89 % | 63,96 % |
| F1-score macro | 57,98 % | 58,02 % |
| Recall Malicious | 99,32 % | 99,48 % |
| Recall Benign | 28,46 % | 28,44 % |

### Matrice de confusion V2

| Classe reelle | Benign predit | Malicious predit |
|---|---:|---:|
| Benign | 5 114 | 12 868 |
| Malicious | 86 | 16 592 |

La version V2 detecte davantage de flux
malveillants que la version V1.

Cependant, le gain global est faible et le
nombre de faux positifs reste important.

Ces resultats montrent que le modele necessite
des ameliorations avant une utilisation
operationnelle.

### Fichiers generes

- models/random_forest_ids.joblib
- models/random_forest_ids_v2.joblib
- reports/ml_metrics.json
- reports/ml_metrics_v2.json
- reports/ml_comparison.csv
- reports/ml_predictions.csv
- reports/ml_predictions_v2.csv
- reports/confusion_matrix.png
- reports/confusion_matrix_v2.png
- reports/ml_validation_results_v2.csv
- data/cleaned/iot23_features.csv
- data/cleaned/iot23_features_v2.csv

Les modeles et les exports volumineux restent
stockes localement.

---

## 17. Benchmarks de performance

Les performances de MongoDB, Neo4j et Redis
ont ete mesurees sur quatre volumes differents :

- 10 000 flux.
- 50 000 flux.
- 100 000 flux.
- 173 114 flux.

Chaque mesure comporte trois repetitions.

Nombre total de mesures :

4 volumes x 3 bases x 3 repetitions = 36 mesures.

### Resultats moyens

| Flux | MongoDB | Neo4j | Redis |
|---:|---:|---:|---:|
| 10 000 | 0,797 s | 4,356 s | 0,267 s |
| 50 000 | 2,921 s | 10,223 s | 0,993 s |
| 100 000 | 6,382 s | 19,362 s | 1,946 s |
| 173 114 | 11,368 s | 32,488 s | 3,330 s |

### Interpretation

Redis presente les temps les plus faibles pour
les operations de cache et d'agregation testees.

MongoDB fournit un stockage documentaire efficace.

Neo4j realise des operations de construction
de noeuds et de relations, ce qui explique
une partie de son cout de traitement.

Les trois systemes ne realisent pas exactement
les memes operations.

Les resultats ne constituent donc pas un classement
universel des performances des bases de donnees.

### Rapports generes

- reports/benchmark_raw_results.csv
- reports/benchmark_summary.csv
- reports/benchmark_scalability.json

---

## 18. Scalabilite et grande echelle

Une experimentation supplementaire a ete realisee
sur un volume de 746 662 flux.

### Comparaison des volumes

| Indicateur | Baseline | Grande echelle |
|---|---:|---:|
| Flux nettoyes | 173 114 | 746 662 |
| Documents MongoDB | 173 114 | 746 662 |
| Flux Neo4j | 173 114 | 746 662 |
| Flux comptabilises Redis | 173 114 | 746 662 |
| Hosts Neo4j | 109 849 | 549 345 |
| Relations Neo4j | 346 228 | 1 493 324 |

Facteur de croissance : 4,31.

### Temps de l'experimentation initiale

| Traitement | Temps |
|---|---:|
| Nettoyage | 46,08 s |
| MongoDB | 127,58 s |
| Neo4j | 152,35 s |
| Redis | 29,82 s |

La reconstruction ulterieure du graphe dans
le nouveau volume securise a dure :

- Baseline : 50,77 secondes.
- Grande echelle : 223,93 secondes.

Ces mesures correspondent a des executions
distinctes et ne doivent pas etre confondues.

Les performances dependent notamment des
ressources disponibles et de l'etat du systeme.

Cette experimentation confirme la capacite
de l'infrastructure locale a traiter un volume
superieur au dataset baseline.

Elle ne constitue pas une evaluation de la
scalabilite distribuee sur plusieurs machines.

---

## 19. Tests et validation

Le pipeline comprend 13 tests fonctionnels
et tests de coherence.

| Test | Resultat sur le poste de reference |
|---|---|
| Connexion MongoDB | PASS |
| Connexion Neo4j | PASS |
| Connexion Redis | PASS |
| Qualite CSV | PASS |
| Coherence des volumes | PASS |
| Identifiants uniques MongoDB | PASS |
| Identifiants partages | PASS |
| Integrite du graphe Neo4j | PASS |
| Distribution des labels | PASS |
| Tracabilite des donnees | PASS |
| Coherence temporelle Redis | PASS |
| Validation Machine Learning | PASS |
| Idempotence du pipeline | PASS |

### Resultat

- Total : 13 tests.
- Reussis : 13.
- Echoues : 0.
- Ignores : 0.
- Taux de reussite : 100 %.

Les tests baseline ont ete valides apres
la reconstruction securisee de Neo4j.

Le test d'idempotence relance les importations
et verifie la conservation des donnees.

L'experience grande echelle dispose de
verifications de coherence specifiques.

### Lancer la validation

```powershell
python run_pipeline.py --validate-only
```

Rapport :

```text
reports/test_results.json
```

---

## 20. Dashboard Streamlit

Le dashboard comprend dix pages :

1. Vue generale.
2. MongoDB.
3. Neo4j.
4. Redis.
5. Machine Learning.
6. Comparaison V1/V2.
7. Qualite des donnees.
8. Benchmarks.
9. Tests et validation.
10. Scalabilite.

Il permet de consulter :

- Les indicateurs globaux.
- Les distributions des classes.
- Les statistiques documentaires.
- Les graphes reseau.
- Les tendances temporelles.
- Les resultats du Machine Learning.
- Les matrices de confusion.
- Les performances des bases.
- Les rapports de qualite.
- Les resultats des tests.
- Les experiences de scalabilite.

### Demarrage

```powershell
python run_pipeline.py --dashboard-only
```

Ou :

```powershell
python -m streamlit run src/dashboard/app.py --server.address 127.0.0.1 --server.port 8501
```

Acces :

http://127.0.0.1:8501

---

## 21. Securite

Les mesures de securite implementees comprennent :

- Authentification MongoDB.
- Authentification Neo4j.
- Authentification Redis.
- Externalisation des mots de passe.
- Utilisation du fichier .env.
- Fourniture d'un fichier .env.example.
- Protection des secrets par .gitignore.
- Limitation des ports a localhost.
- Utilisation de volumes persistants.
- Sauvegardes des donnees.

Les mots de passe doivent etre differents
pour chaque installation.

Toute information d'authentification exposee
doit etre renouvelee.

Les secrets ne doivent jamais etre inclus dans
les commits, les rapports ou les captures d'ecran.

Le renouvellement final des secrets exposes
et la verification de l'historique Git restent
des points de controle avant livraison.

---

## 22. Sauvegardes

Des sauvegardes ont ete realisees sur le poste
de reference pour les trois bases :

- mongo-backup.gz
- neo4j-backup.tar.gz
- redis-backup.rdb

Elles sont conservees en dehors du repository.

L'ancien volume Neo4j est egalement conserve
apres reconstruction de la base.

La presence des sauvegardes a ete verifiee.

La restauration complete doit encore etre
testee dans un environnement isole avant
de garantir leur exploitabilite.

---

## 23. Rapports experimentaux

Les principaux rapports produits sont :

| Fichier | Contenu |
|---|---|
| quality_iot23.json | Qualite baseline |
| quality_large.json | Qualite grande echelle |
| mongo_import_metrics.json | Ingestion MongoDB |
| mongo_exploration.json | Requetes MongoDB |
| neo4j_metrics.json | Construction du graphe |
| redis_metrics.json | Statistiques Redis |
| ml_metrics.json | Resultats Random Forest V1 |
| ml_metrics_v2.json | Resultats Random Forest V2 |
| ml_comparison.csv | Comparaison des modeles |
| test_results.json | Resultats des tests |
| benchmark_raw_results.csv | Mesures individuelles |
| benchmark_summary.csv | Resultats moyens |
| benchmark_scalability.json | Analyse des benchmarks |
| large_scale_metrics.json | Experimentation grande echelle |
| pipeline_execution.json | Execution automatique |
| final_counts_validation.json | Verification des volumes |

Les rapports sont produits dans le dossier reports/.

Certains fichiers sont conserves localement et
ne sont pas necessairement presents sur GitHub.

---

## 24. Collaboration GitHub

Git et GitHub sont utilises pour partager
les scripts et suivre les modifications du projet.

### Verifier les modifications

```powershell
git status
```

### Recuperer les modifications

```powershell
git pull origin main
```

### Enregistrer les modifications

Ajouter uniquement les fichiers verifies :

```powershell
git add README.md requirements.txt run_pipeline.py
git commit -m "Update pipeline and documentation"
git push origin main
```

Chaque membre conserve localement :

- Ses mots de passe.
- Son fichier .env.
- Ses volumes Docker.
- Ses fichiers de donnees.
- Ses modeles.
- Ses sauvegardes.

Les bases locales ne sont pas synchronisees
automatiquement par GitHub.

---

## 25. Limites du projet

Les principales limites identifiees sont :

- Utilisation d'echantillons du dataset IoT-23.
- Ressources materielles locales limitees.
- Infrastructure non distribuee.
- Desequilibre des classes.
- Valeurs manquantes dans certaines variables.
- Nombre important de faux positifs.
- Generalisation limitee a de nouvelles captures.
- Absence de detection reseau en temps reel.
- Absence de validation en environnement de production.
- Restauration des sauvegardes restant a tester.

Les performances des modeles doivent etre
interpretees avec prudence.

---

## 26. Perspectives

Plusieurs ameliorations peuvent etre envisagees :

- Utilisation du dataset complet.
- Integration d'Apache Spark.
- Integration d'Apache Kafka.
- Rejeu des flux avec Redis Streams.
- Traitement distribue sur plusieurs machines.
- Comparaison avec XGBoost.
- Optimisation du seuil de classification.
- Reduction des faux positifs.
- Analyse plus avancee des graphes.
- Detection d'anomalies.
- Surveillance reseau en temps reel.
- Automatisation des sauvegardes.
- Mise en place de tests CI/CD.
- Deploiement dans un environnement de production.

---

## 27. Conclusion

Ce projet propose une infrastructure Big Data
multi-bases pour l'analyse des flux IoT et la
detection d'intrusions.

L'integration de MongoDB, Neo4j et Redis permet
de combiner stockage documentaire, analyse
relationnelle et acces rapide aux statistiques.

Les experimentations ont permis de traiter
173 114 flux en baseline et 746 662 flux
en grande echelle.

Les 36 mesures de benchmark permettent d'analyser
les performances des trois technologies.

Les 13 tests baseline reussis confirment
la coherence et l'idempotence du pipeline
sur le poste de reference.

Le Machine Learning constitue une premiere
approche de detection d'intrusions, avec des
limites de generalisation et de faux positifs
clairement identifiees.

L'automatisation et le dashboard facilitent
l'exploitation et la reproductibilite du projet.

---

## 28. References

- IoT-23 Dataset :
  https://www.stratosphereips.org/datasets-iot23

- Python :
  https://docs.python.org/

- MongoDB :
  https://www.mongodb.com/docs/

- Neo4j :
  https://neo4j.com/docs/

- Redis :
  https://redis.io/docs/

- Scikit-learn :
  https://scikit-learn.org/stable/

- Streamlit :
  https://docs.streamlit.io/

- Docker :
  https://docs.docker.com/

---

## 29. Auteurs

Projet realise en binome dans le cadre
du Master 2 Big Data.

Annee universitaire : 2026/2027.

Projet academique de recherche et d'experimentation
sur les infrastructures Big Data et la cybersecurite.
