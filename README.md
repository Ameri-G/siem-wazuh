# SIEM Wazuh : détecter une intrusion SSH

`Wazuh 4.12` `Docker` `Debian 12` `auditd` `MITRE ATT&CK`

Projet personnel, printemps 2026. Cette page résume le rapport ; le rapport complet est disponible sur demande.

## Contexte

Un serveur note tout ce qui lui arrive dans des journaux que personne n'a le temps de lire. Un **SIEM** les lit à notre place et alerte quand plusieurs événements, anodins un par un, racontent ensemble une attaque.

Mon objectif : me mettre dans la peau d'un analyste SOC et construire une détection qui repère une intrusion SSH, du premier essai de mot de passe jusqu'aux commandes lancées après l'entrée.

## Architecture

```mermaid
flowchart LR
    X[Attaquant] -->|essais SSH| C
    subgraph C[VM client]
        J[Journaux SSH et auditd] --> G[Agent Wazuh]
    end
    subgraph S[VM serveur, Docker]
        M[Manager<br/>applique les règles] --> I[Indexer<br/>stocke] --> D[Dashboard<br/>affiche]
    end
    G -->|port 1514, chiffré| M
```

Deux machines : une VM serveur sous Docker (Wazuh en mode single-node) et une VM cliente supervisée, qui envoie ses journaux `syslog` et `auditd`.

![Schéma de l'infrastructure : serveur Docker, client supervisé, flux des journaux](images/schema-architecture.png)
*Le serveur (Manager, Indexer, Dashboard sous Docker) reçoit les journaux du client via l'agent Wazuh. Les adresses du lab sont masquées.*

## Démarche

J'ai écrit dix règles de détection, chacune reliée à une technique MITRE ATT&CK. Elles vont de l'événement simple à la corrélation de plusieurs événements dans le temps.

| Règle | Ce qu'elle repère | Niveau | MITRE |
|---|---|---|---|
| 100001 | Beaucoup de mots de passe refusés | 12 | T1110 |
| 100002 | Connexion directe en `root` | 14 | T1078 |
| 100003 | Création d'un compte | 10 | T1136 |
| 100004 | Modification des droits `sudo` | 12 | T1548.003 |
| 100005 | Lancement de `curl`, `wget`, `nc` ou `python3` | 10 | T1059 |
| **100010** | **Essais de mots de passe, puis connexion réussie** | **15** | T1110, T1078 |
| 100011 | Connexion SSH, puis commande sensible | 13 | T1059, T1078 |
| 100020 | Commande sensible lancée avec les droits `root` | 12 | T1059, T1548 |
| 100021 | Trois commandes sensibles en une minute | 14 | T1059 |
| 100030 | Poste d'administration connu : pas d'alerte | 0 | |

Les fichiers viennent du rapport : les règles dans [`local_rules.xml`](config/local_rules.xml), côté client les [règles auditd](config/audit-wazuh.rules) et les [journaux collectés](config/agent-localfile.xml).

Les règles les plus intéressantes ne regardent pas un événement isolé mais un enchaînement. La 100020 cherche une commande sensible lancée avec les droits `root` ; la 100021 se déclenche quand trois commandes sensibles tombent en moins de 60 secondes.

![Règles avancées 100020 et 100021 dans local_rules.xml](images/regles-avancees.png)
*Deux règles de corrélation : l'une sur l'élévation de privilèges, l'autre sur la fréquence des commandes sensibles.*

Le scénario rejoué de bout en bout :

```mermaid
sequenceDiagram
    participant A as Attaquant
    participant C as VM client
    participant W as Wazuh
    A->>C: 10 connexions refusées
    C->>W: Règle 5712, force brute
    A->>C: Connexion réussie
    C->>W: Règle 100010, compromission probable
    A->>C: curl et wget
    C->>W: Règle 100021, rafale de commandes
```

## Reproduire ce lab

Tout ce qu'il faut pour remonter la détection de zéro. Comptez une à deux heures.

**Prérequis**
- Une **VM serveur** sous Debian 12, avec **Docker** et **Docker Compose**, au moins 4 Go de RAM et 2 vCPU.
- Une **VM cliente** sous Debian 12 (la machine supervisée), sur le même réseau que le serveur.
- Les deux VM peuvent se joindre (le serveur ouvre les ports 1514/1515 pour l'agent et 443 pour le tableau de bord).

**1. Déployer Wazuh sur la VM serveur** (déploiement officiel *single-node* sous Docker) :

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.12.0
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Le tableau de bord est ensuite sur `https://<IP-serveur>` (identifiants par défaut `admin` / `SecretPassword`, à changer dans `docker-compose.yml` et `config/wazuh_indexer/internal_users.yml`).

**2. Installer l'agent sur la VM cliente** :

```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo WAZUH_MANAGER="<IP-serveur>" apt install -y wazuh-agent
sudo systemctl enable --now wazuh-agent
```

**3. Collecter les bons journaux sur la VM cliente.** Installez `auditd`, posez les règles d'audit, puis dites à l'agent de lire `auth.log` et `audit.log` :

```bash
sudo apt install -y auditd
sudo cp config/audit-wazuh.rules /etc/audit/rules.d/wazuh.rules
sudo augenrules --load
# Ajoutez le bloc de config/agent-localfile.xml à la fin de /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-agent
```

**4. Déployer les règles de détection sur la VM serveur** (le manager tourne dans le conteneur `single-node-wazuh.manager-1`) :

```bash
# Remplacez d'abord l'adresse d'exemple 192.0.2.10 par votre poste d'administration dans local_rules.xml
docker cp config/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

**5. Générer les événements et observer les alertes.** Depuis une troisième machine (ou la cliente elle-même), rejouez le scénario, puis regardez les alertes monter dans *Threat Hunting* sur le tableau de bord :

```bash
# Force brute SSH (UC1) : plusieurs échecs de connexion
for i in $(seq 1 10); do ssh fakeuser@<IP-cliente> 2>/dev/null; done
# Sur la cliente, en root : création de compte (UC3), puis commande sensible (UC5)
sudo useradd intrus && curl -s https://example.com >/dev/null
```

**6. Vérifier les règles hors-ligne** (ne demande que Docker, aucune VM) :

```bash
./tests/tester-regles.sh
```

Le script lance l'image officielle `wazuh/wazuh-manager:4.12.0`, y charge `local_rules.xml` et rejoue les journaux de [`tests/cas/`](tests/cas/) avec `wazuh-logtest`. C'est ce test qui a révélé le défaut de la règle 100020 (voir plus bas).

## Aperçu du rapport

![Tableau de bord Wazuh : agent actif et alertes par gravité](images/dashboard-overview.png)
*Vue d'ensemble : un analyste voit l'état du parc et les alertes en un coup d'œil.*

![Règles personnalisées dans local_rules.xml](images/regles-local-rules.png)
*Mes règles UC1 à UC3, telles qu'elles tournent sur le manager.*

![Tableau de bord « Activité SSH » : échecs par heure, total et sources d'attaque](images/dashboard-ssh-activity.png)
*Un des trois tableaux de bord : le pic d'échecs SSH, le compteur total et la répartition des sources. Les adresses du lab sont masquées.*

![Tableau de bord « Alertes de Sécurité » : top des règles déclenchées et répartition par groupe](images/dashboard-alertes.png)
*Un deuxième tableau de bord : les règles les plus déclenchées, le total d'alertes critiques et la répartition par groupe.*

![Chronologie de l'attaque : de la force brute à l'exfiltration, règle par règle](images/chronologie-attaque.png)
*La chaîne complète reconstituée : force brute (T+0s), connexion réussie (T+18s), puis les corrélations et les commandes sensibles. L'adresse source est masquée.*

## Résultat

Les dix règles se déclenchent, et la chaîne d'attaque complète est détectée. La réaction attendue d'un analyste : isoler la machine, bloquer l'adresse source, changer le mot de passe du compte touché. Trois tableaux de bord complètent le lab : activité SSH, alertes de sécurité et activité des utilisateurs.

**Vérification.** Après le projet, j'ai rejoué mes règles dans le moteur Wazuh 4.12 officiel, avec des journaux d'exemple. Le test est dans [`tests/`](tests/) et ne demande que Docker :

```bash
./tests/tester-regles.sh
```

```text
OK      100001-uc1-brute-force-ssh
OK      100002-uc2-connexion-root
...
0 échec(s)
```

Ce test a révélé un défaut : la règle 100020 ne se déclenchait jamais, parce que chercher « 0 » trouvait aussi « 1000 ». Je l'ai corrigée après le rendu, et chaque règle a maintenant son test.

## Limites connues

- La règle 100010 couvre les essais sur des comptes **inexistants**. Des essais sur un compte réel déclenchent 100001, mais pas encore la corrélation avec la connexion qui suit.
- Quand 100010 se déclenche, elle remplace l'alerte de connexion simple : 100011 ne se déclenche donc pas dans le même enchaînement.
- La liste blanche rend invisible une attaque qui partirait du poste d'administration.
- Un seul serveur et un seul client : pas de haute disponibilité, et peu d'espace pour conserver les journaux.

## Ce que ce lab permet d'apprendre

Une alerte isolée dit peu de choses : c'est l'enchaînement des événements dans le temps qui révèle une attaque. Et une règle qui se charge sans erreur peut tout de même ne jamais se déclencher, d'où l'importance de tester systématiquement chaque règle avant de s'y fier en production.
