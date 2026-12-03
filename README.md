# Heartbleed Box

Heartbleed Box est un laboratoire local destiné à illustrer la vulnérabilité
Heartbleed (CVE-2014-0160) dans une ancienne version d’OpenSSL. Le conteneur
compile OpenSSL 1.0.1f, démarre un serveur HTTPS de démonstration et sert un
formulaire de connexion factice. Les scripts du laboratoire permettent ensuite
d’envoyer une requête locale et d’observer la réponse du serveur.

> **Avertissement — laboratoire uniquement**
>
> L’image utilise volontairement un serveur vulnérable. Ne l’exécutez que dans
> un environnement isolé et sur votre propre machine. N’exposez pas le port
> `4433` à un réseau ou à Internet et n’utilisez jamais ces outils contre un
> système tiers sans autorisation explicite. Utilisez uniquement des
> identifiants fictifs : une réponse Heartbleed peut contenir des données
> résiduelles en mémoire.

## Contenu

| Fichier | Rôle |
| --- | --- |
| `Dockerfile` | Construit l’image avec OpenSSL 1.0.1f et configure le serveur HTTPS sur le port `4433`. |
| `build.sh` | Construit l’image Docker `heartbleed-box`. |
| `run.sh` | Démarre le conteneur et publie le port `4433` de l’hôte. Voir la note de sécurité ci-dessous avant de l’utiliser. |
| `login-form.html` | Formulaire factice servi par le conteneur. |
| `simulate-post.sh` | Envoie un POST local avec des valeurs de test fournies en arguments. |
| `exploit.py` | Démonstration Python qui se connecte uniquement à `localhost:4433` et affiche la réponse reçue. |
| `attack.py` | Outil distinct de test/exploitation TLS, configurable pour différentes cibles. Il n’est pas nécessaire pour suivre le laboratoire local décrit ici. |
| `name.sh` | Définit le nom de l’image utilisé par les scripts shell. |

Les fichiers `attack.py.bak` et `attack.py.py3-before-hexdump.backup`, s’ils
sont présents, sont des copies de sauvegarde et ne sont pas requis pour le
laboratoire.

## Prérequis

- Docker avec le moteur et la commande `docker` disponibles.
- Python 3 pour exécuter `exploit.py`.
- Un terminal compatible avec les scripts shell (Linux, macOS ou WSL).
- Le port local `4433` libre.

## Démarrer le laboratoire

Depuis la racine du dépôt, construisez l’image :

```sh
./build.sh
```

Lancez-la en la liant explicitement à l’interface locale. Cette commande
prévient l’exposition du port sur les autres interfaces réseau de l’hôte :

```sh
docker run --rm -it \
  -p 127.0.0.1:4433:4433 \
  --memory=512m --memory-swap=512m \
  --name heartbleed-box \
  heartbleed-box
```

Gardez ce terminal ouvert : le serveur tourne au premier plan. Pour l’arrêter,
utilisez `Ctrl+C`; l’option `--rm` supprime ensuite le conteneur.

> `run.sh` publie actuellement le port avec `-p 4433:4433`, sans limiter
> explicitement l’écoute à `127.0.0.1`. Pour ce laboratoire, préférez la
> commande ci-dessus, particulièrement sur un réseau partagé.

## Effectuer la démonstration

Dans un deuxième terminal, envoyez des valeurs **fictives** au formulaire :

```sh
./simulate-post.sh demo-user demo-password
```

Le script envoie un POST à `https://localhost:4433/submit`. Il peut afficher
un avertissement lié au certificat autosigné et la réponse du serveur. Les
arguments de ligne de commande peuvent être conservés dans l’historique du
shell ou visibles brièvement dans la liste des processus : n’y mettez pas de
vrais mots de passe.

Vous pouvez aussi ouvrir <https://localhost:4433> dans un navigateur et
accepter l’avertissement de certificat autosigné **uniquement pour ce
laboratoire**. Saisissez des valeurs fictives.

Enfin, dans le terminal utilisé pour envoyer le POST, exécutez :

```sh
python3 exploit.py
```

Le script se connecte à `localhost:4433`, envoie les données de démonstration
et affiche la réponse reçue. L’observation dépend de l’état mémoire et du
comportement du serveur : la présence d’identifiants dans la réponse n’est pas
garantie. N’interprétez pas une réponse vide comme preuve qu’un serveur est
correctement corrigé.

## À propos de `attack.py`

`attack.py` est un outil séparé qui accepte une cible réseau. Il n’est pas
utilisé par les étapes précédentes et ce README ne fournit pas de procédure
d’utilisation contre des hôtes distants. Ne l’utilisez que dans un laboratoire
isolé, sur des systèmes que vous possédez ou pour lesquels vous avez une
autorisation explicite.

## Dépannage

- **Le port est déjà utilisé** : arrêtez le service qui écoute sur `4433` ou
  libérez ce port avant de démarrer le conteneur.
- **Échec de connexion dans `exploit.py`** : vérifiez que le conteneur est
  toujours démarré et que le port est publié sur `127.0.0.1:4433`.
- **Avertissement du navigateur sur le certificat** : le certificat est
  autosigné et destiné à la démonstration locale. Ne désactivez pas les
  vérifications de certificat pour une navigation ordinaire.
- **Erreur de construction Docker** : vérifiez l’accès au moteur Docker et au
  réseau nécessaire pour récupérer l’image Ubuntu et le code source OpenSSL.

## Contexte et références

Ce dépôt accompagne l’article Synopsys consacré à Heartbleed :
<https://www.synopsys.com/blogs/software-security/heartbleed-vulnerability-appsec-deep-dive/>.

Le logiciel est distribué sous la licence MIT; voir [`LICENSE`](./LICENSE).
