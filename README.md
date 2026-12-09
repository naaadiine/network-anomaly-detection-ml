# Détection intelligente des anomalies dans le trafic réseau

**Module Python – ENSA Béni Mellal**  
**Sujet 1 : NumPy, Scikit-Learn et Matplotlib**

---

# Équipe

| Nom |
|------|
| ZOUHIR Iness |
| ELHAMRI Abdessamad |
| EL BAZ Fatima |
| HARAGUA Nadine |
| CHEMSI Maroua |

---

# 1. Présentation du projet

Ce projet a pour objectif d'analyser un trafic réseau afin d'identifier automatiquement des comportements potentiellement anormaux à partir du dataset **CIC-IDS2017**.

L'approche repose sur trois bibliothèques principales :

- **NumPy** pour le chargement, le traitement et l'analyse statistique des données ;
- **Scikit-Learn** pour la normalisation des données et l'algorithme de clustering **K-Means** ;
- **Matplotlib** pour la visualisation graphique des résultats.

Le principe consiste à regrouper automatiquement les connexions réseau présentant des caractéristiques similaires puis à analyser les groupes obtenus afin de mettre en évidence des comportements atypiques.

| Aspect | Description |
|----------|-------------|
| Intelligence Artificielle | Apprentissage non supervisé avec K-Means |
| Cybersécurité | Analyse et détection de comportements inhabituels dans le trafic réseau |
| Analyse de données | Statistiques descriptives avec NumPy |
| Visualisation | Représentation graphique des clusters avec Matplotlib |

---

# 2. Dataset utilisé

Dataset :

**CIC-IDS2017 (Canadian Institute for Cybersecurity)**

Fichier utilisé :

```text
Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

Ce fichier contient :

- du trafic réseau normal ;
- du trafic issu d'attaques DDoS ;
- plusieurs dizaines de caractéristiques décrivant chaque connexion réseau.

Chaque ligne représente une connexion réseau.

Chaque colonne représente une caractéristique réseau telle que :

- Flow Duration ;
- Total Fwd Packets ;
- Total Backward Packets ;
- Flow Bytes/s ;
- Flow Packets/s.

---

# 3. Prérequis

- Python 3.x
- pip

Bibliothèques utilisées :

| Bibliothèque | Rôle |
|-------------|------|
| NumPy | Chargement, manipulation et statistiques |
| Scikit-Learn | Standardisation et clustering K-Means |
| Matplotlib | Génération des graphiques |

---

# 4. Installation

Installer les bibliothèques nécessaires :

```bash
pip install numpy scikit-learn matplotlib
```

Vérifier l'installation :

```bash
python --version
```

---

# 5. Structure du projet

```text
projet-numpy-anomalies/
│
├── README.md
├── main.py
│
├── data/
│   └── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
│
├── report/
│
└── presentation/
```

---

# 6. Exécution

Modifier le chemin du dataset dans le script :

```python
chemin = r"C:\Users\...\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
```

Puis exécuter :

```bash
python main.py
```

Le programme effectue automatiquement :

- chargement des données ;
- nettoyage du dataset ;
- calcul des statistiques ;
- normalisation ;
- clustering K-Means ;
- analyse des clusters ;
- génération des graphiques.

---

# 7. Méthodologie

## Étape 1 : Chargement et nettoyage des données

Le dataset est chargé à l'aide de :

```python
np.genfromtxt()
```

Le programme :

- importe le fichier CSV ;
- convertit les données en nombres réels ;
- remplace les valeurs infinies par des valeurs manquantes (NaN) ;
- supprime les lignes invalides.

Cette étape garantit que seules les données exploitables sont conservées.

---

## Étape 2 : Analyse statistique avec NumPy

Les statistiques suivantes sont calculées :

```python
np.mean()
np.std()
np.min()
np.max()
```

Ces indicateurs permettent d'étudier le comportement général du trafic réseau.

Les statistiques calculées sont :

- moyenne ;
- écart-type ;
- valeur minimale ;
- valeur maximale.

---

## Étape 3 : Normalisation des données

Les caractéristiques du dataset possèdent des échelles très différentes.

Exemple :

```text
Flow Duration : 100000

Total Fwd Packets : 15
```

Afin d'éviter qu'une caractéristique domine les autres, les données sont standardisées avec :

```python
StandardScaler()
```

Le centrage-réduction permet de ramener toutes les variables sur une même échelle.

---

## Étape 4 : Clustering avec K-Means

Le modèle utilisé est :

```python
KMeans(
    n_clusters=2,
    random_state=42,
    n_init=10
)
```

K-Means regroupe automatiquement les connexions réseau présentant des comportements similaires.

Deux clusters sont créés :

- Cluster 0
- Cluster 1

Chaque connexion est associée au cluster dont le centroïde est le plus proche.

---

## Étape 5 : Analyse des clusters

Pour chaque cluster, le programme calcule :

- le nombre de connexions ;
- le pourcentage du trafic ;
- le profil moyen des connexions.

Exemple :

```text
Cluster 0 : 85000 connexions (55%)

Cluster 1 : 70000 connexions (45%)
```

L'analyse permet de comparer les comportements représentés dans chaque groupe.

---

# 8. Visualisations produites

Le programme génère trois visualisations.

---

## Graphique 1 : Nuage de points

Représentation des connexions réseau selon leurs deux premières caractéristiques.

Chaque couleur représente un cluster.

Les centroïdes calculés par K-Means apparaissent sous forme de grandes croix rouges.

Objectif :

- visualiser les regroupements réalisés par l'algorithme ;
- observer la séparation entre les clusters.

---

## Graphique 2 : Diagramme à barres

Ce graphique affiche :

- le nombre de connexions par cluster ;
- le pourcentage de trafic représenté par chaque groupe.

Objectif :

- comparer l'importance relative de chaque cluster.

---

## Graphique 3 : Diagramme circulaire

Ce graphique représente :

- la répartition globale du trafic ;
- la proportion occupée par chaque cluster.

Objectif :

- visualiser rapidement la distribution du trafic réseau.

---

# 9. Résultats obtenus

Le système permet :

- d'analyser plusieurs milliers de connexions réseau ;
- d'automatiser le regroupement des comportements similaires ;
- d'extraire des statistiques descriptives ;
- d'observer les différences entre groupes de trafic ;
- d'identifier des comportements potentiellement atypiques nécessitant une investigation complémentaire.

---

# 10. Limites de la méthode

- K-Means est un algorithme non supervisé.
- Les clusters ne correspondent pas automatiquement à des attaques.
- Le résultat dépend fortement du nombre de clusters choisi.
- Certains comportements malveillants peuvent ressembler à du trafic normal.
- Une validation humaine reste nécessaire pour confirmer une anomalie.

---

# 11. Livrables

Le projet comprend :

- Code source Python commenté (`main.py`)
- Dataset CIC-IDS2017
- Présentation PowerPoint
- Rapport du projet
- README.md

---

# 12. Références

### Dataset CIC-IDS2017

https://www.unb.ca/cic/datasets/ids-2017.html

### Documentation NumPy

https://numpy.org/

### Documentation Scikit-Learn

https://scikit-learn.org/

### Documentation Matplotlib

https://matplotlib.org/

---

# Conclusion

Ce projet met en œuvre une approche simple de détection d'anomalies réseau basée sur l'analyse statistique et le clustering. Grâce à NumPy, Scikit-Learn et Matplotlib, il est possible de transformer un trafic réseau brut en informations exploitables et de mettre en évidence des comportements potentiellement inhabituels au sein du réseau.