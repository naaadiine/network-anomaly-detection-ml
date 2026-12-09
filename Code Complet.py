import numpy as np
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
import matplotlib.pyplot as plt

print("\n\n")


# ÉTAPE 1 : Chargement et préparation du dataset (CIC-IDS2017)

print(" ===================================================================")
print("  ÉTAPE 1 :Chargement et nettoyage des données (NumPy) ")
print(" ===================================================================")

# Chemin d'accès vers le fichier CSV du dataset CIC-IDS2017
chemin = r"C:\Users\Abdo\Downloads\MachineLearning.csv\MachineLearning.csv\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

# Chargement du fichier sous forme de tableau de chaînes de caractères pour éviter les plantages (IP, texte 'BENIGN', etc.)
data_str = np.genfromtxt(chemin, delimiter=",", dtype=str, skip_header=1)    
print(f"1. Dimensions initiales chargées : {data_str.shape}") 

# Extraction des colonnes numériques du milieu (on ignore la 1ère colonne des ports et la dernière du type du trafic)
tableau_str = data_str[:, 1:-1]    
# Conversion de toutes les données textuelles extraites en nombres décimaux 
tableau = tableau_str.astype(float) 

# Remplacement des valeurs infinies (résultant d'une division par zéro en cybersécurité) par NaN
tableau[np.isinf(tableau)] = np.nan 
# Création d'un masque booléen pour détecter les lignes propres (sans aucune valeur NaN)
valeurs_nettoyees = ~np.isnan(tableau).any(axis=1)  

# Filtrage du tableau pour ne conserver que les lignes valides et propres
tableau = tableau[valeurs_nettoyees] 
print(f"2. Dimensions finales après nettoyage : {tableau.shape}\n") 



# ÉTAPE 2 : Calculs statistiques avec NumPy

print(" ===================================================================")
print("  ÉTAPE 2 : STATISTIQUES DES CONNEXIONS (NumPy) ")
print(" ===================================================================")

# Calcul de la moyenne de la première caractéristique
moyennes = np.mean(tableau, axis=0)  

# Calcul de l'écart-type de la première caractéristique
ecarts_types = np.std(tableau, axis=0)  

# Calcul de la valeur minimale de la première caractéristique
minimums = np.min(tableau, axis=0)   

# Calcul de la valeur maximale de la première caractéristique
maximums = np.max(tableau, axis=0)   

# Affichage des statistiques de la première caractéristique (durée du flux)
print(f"Nombre de caractéristiques analysées(colonnes): {tableau.shape[1]}") 
print(f"Moyenne de la 1ère caractéristique : {moyennes[0]:.2f} microsecondes")
print(f"Écart-type de la 1ère caractéristique : {ecarts_types[0]:.2f} microsecondes")
print(f"Valeur Min / Max de la 1ère caractéristique : {minimums[0]} microsecondes / {maximums[0]} microsecondes\n")

#pour voir les statistiques de toutes les colonnes
'''
print(f"Nombre total de caractéristiques (colonnes) analysées : {tableau.shape[1]}\n")
# Boucle pour afficher clairement les statistiques de CHAQUE colonne (caractéristique) du dataset
for i in range(tableau.shape[1]):
    
    print(f"--- caracteristique {i+1} (Colonne {i+1}) ---")
    print(f"  • Moyenne   : {moyennes[i+1]:.2f}")
    print(f"  • Écart-type: {ecarts_types[i+1]:.2f}")
    print(f"  • Min / Max : {minimums[i+1]} / {maximums[i+1]}\n")
'''



# ÉTAPE 3 : Implémentation de K-means (Scikit-learn)

print(" ===================================================================")
print("  ÉTAPE 3 : Entraînement de l'algorithme K-means (CLUSTERING AVEC K-MEANS) ")
print(" ===================================================================")

# 2. Centrage-réduction automatiquement par standardscaler
normalisateur = StandardScaler() # la variable normalisateur basé sur standardscaler pour la normalisation automatique
donnees_normalisees = normalisateur.fit_transform(tableau)  #pour calculer la moyenne et ecart-type et pour ramener toutes les valeurs sur le meme echelle.
print(f"Forme des données normalisées : {donnees_normalisees.shape}")  

# Initialisation du modèle K-means avec 2 clusters (Normal vs Attaque DDoS)
kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
# Entraînement du modèle et prédiction des clusters pour chaque ligne de données
clusters = kmeans.fit_predict(donnees_normalisees) #calcule des centroides et attribue chaque cnx au plus proche.
# Extraction des identifiants uniques des clusters et du nombre de connexions par groupe
valeurs_uniques, effectifs = np.unique(clusters, return_counts=True)

# Boucle pour afficher le volume et le pourcentage de chaque cluster formé
for i in range(len(valeurs_uniques)):   
    id_cluster = valeurs_uniques[i]
    nb_connexions = effectifs[i]
    pourcentage = (nb_connexions / len(clusters)) * 100
    
    print(
        f"Cluster {id_cluster} : {nb_connexions} connexions"
        f" ({pourcentage:.2f}%)\n"
    )


# ÉTAPE 4 : Analyse des clusters et recherche des anomalies

print(" ===================================================================")
print("  ÉTAPE 4 : Analyse de la composition des clusters ")
print(" ===================================================================")

# Analyse détaillée de chaque cluster identifié
for id_cluster in valeurs_uniques:
    # Création d'un masque booléen pour isoler les lignes appartenant au cluster actuel
    mask_cluster = (clusters == id_cluster) #selectionne uniquement les cnx de chaque cluster
    # Extraction des données brutes correspondantes à ce cluster
    data_cluster = tableau[mask_cluster]  
    
    # Calcul de la moyenne des caractéristiques pour ce cluster spécifique
    moyennes_cluster = np.mean(data_cluster, axis=0)  

    print(       
        f"-> Profil moyen du Cluster {id_cluster} (1ère caractéristique) :"
        f" {moyennes_cluster[0]:.2f} microsecondes\n"
    )

#pour afficher la moyennes de chaqu'une des caracteristiques il necessite un autre calcul apres une autre separation en 2 clusters (0(attaque), 1(trafic normal)) ....l'affichage precedent donne directement sans calcule
'''
    print(f"-> Profil moyen complet du Cluster {id_cluster} :")
    for index_colonne, valeur_moyenne in enumerate(moyennes_cluster):
        print(f"   Caractéristique {index_colonne+1} : {valeur_moyenne:.2f}\n")
'''


# ÉTAPE 5 : Visualisation avec matplotlib

print(" ===================================================================")
print("  ÉTAPE 5 : Visualisation graphique  ")
print(" ===================================================================")

# Graphique 1 : Nuage de points principal (par Scatter Plot)
plt.figure(figsize=(10, 6))
# Tracé des connexions réseau en fonction de leurs deux premières caractéristiques colorées par cluster
plt.scatter(x=tableau[:, 0], y=tableau[:, 1], c=clusters, cmap="viridis", alpha=0.6, s=15) #alpha cest la transparence

# Récupération des coordonners exacte des centroïdes normalisés calculés par le modèle K-means
centroides_normalises = kmeans.cluster_centers_

#pour convertir les centoides vers lechelle originale.
centroides_original = normalisateur.inverse_transform(centroides_normalises)

# Affichage des centroïdes sous forme de grandes croix rouges sur le graphique
plt.scatter(    
    centroides_original[:, 0],
    centroides_original[:, 1],
    c="red",
    marker="X",            
    s=250,
    label="Centroïdes (Centres)", 
)

# Habillage et configuration du graphique principal
plt.title(          
    "Détection d'anomalies de trafic réseau par K-means",
    fontsize=14,         
    fontweight="bold",   #epaisseur en gras
)
plt.xlabel("Caractéristique 1 (ex: Durée du flux)", fontsize=11)    
plt.ylabel("Caractéristique 2 (ex: Nombre de paquets Fwd)", fontsize=11) 
plt.legend()  
plt.grid(True, linestyle="--", alpha=0.5)   #Affiche une grille en pointillés, alpha cest la transparence
plt.show()  


# Graphique 2 : Répartition en diagramme à barres 
plt.figure(figsize=(8, 5))

valeurs_uniques, effectifs = np.unique(clusters, return_counts=True)

noms_clusters = [f"Cluster {i}" for i in valeurs_uniques]
couleurs = ['#2b5c8f', '#d9534f']  #bleu,rouge

# Création des barres représentant le volume de chaque cluster
bars = plt.bar(noms_clusters, effectifs, color=couleurs, width=0.5, alpha=0.85)#width cest largeur de la bar

plt.title("Volume des connexions par Cluster (K-means)", fontsize=14, fontweight="bold")
plt.xlabel("Groupes identifiés", fontsize=11)
plt.ylabel("Nombre de connexions", fontsize=11)
plt.grid(axis='y', linestyle="--", alpha=0.5) #axis='y' cest pour une grille horizontale

plt.show()



# Graphique 3 : Diagramme circulaire 
plt.figure(figsize=(7, 7))

# Définition des libellés et des couleurs pour le diagramme circulaire
labels = [f"Cluster {i} (Majorité Anomalie/DDoS)" if i == 0 else f"Cluster {i} (Majorité Normal)" for i in valeurs_uniques]
couleurs_pie = ['#3498db', '#e74c3c'] #bleu,rouge
explode = (0, 0.1) #cest pour détacher légèrement une partie à l'autre

# Création du diagramme circulaire 
plt.pie(
    effectifs, 
    labels=labels, 
    autopct='%1.2f%%',          
    startangle=140,              
    colors=couleurs_pie, 
    explode=explode, 
    shadow=True,                #cest pour active l'ombre
    #text properties=textprops
    textprops={'fontsize': 11, 'fontweight': 'bold'} #cest pour l'écriture des pourcentages
)
plt.title("Répartition en Pourcentage du Trafic Réseau par Cluster", fontsize=14, fontweight="bold")
plt.show()