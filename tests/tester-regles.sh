#!/usr/bin/env bash
# Rejoue des journaux d'exemple dans le moteur Wazuh 4.12 officiel et vérifie
# que chaque règle personnalisée se déclenche. Il suffit d'avoir Docker.
# Usage : ./tests/tester-regles.sh
set -euo pipefail

ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image="wazuh/wazuh-manager:4.12.0"
conteneur="test-regles-wazuh-$$"

trap 'docker rm -f "$conteneur" >/dev/null 2>&1 || true' EXIT

echo "Démarrage de $image (environ 700 Mo au premier lancement)"
docker run -d --name "$conteneur" --entrypoint sleep "$image" 900 >/dev/null
docker cp "$ici/../config/local_rules.xml" "$conteneur:/tmp/local_rules.xml" >/dev/null
docker exec "$conteneur" bash -c '
  cd /var/ossec
  cp -an data_tmp/permanent/var/ossec/. .
  cp -an data_tmp/exclusion/var/ossec/. .
  install -o root -g wazuh -m 660 /tmp/local_rules.xml etc/rules/local_rules.xml
  bin/wazuh-analysisd -t && bin/wazuh-db && bin/wazuh-analysisd
' >/dev/null 2>&1 || { echo "Les règles ne se chargent pas."; exit 1; }
for _ in $(seq 30); do
  docker exec "$conteneur" grep -q "Logtest started" /var/ossec/logs/ossec.log && break
  sleep 1
done

echecs=0
for cas in "$ici"/cas/*.log; do
  nom="$(basename "$cas" .log)"
  attendu="${nom%%-*}"
  sortie="$(docker exec -i "$conteneur" /var/ossec/bin/wazuh-logtest < "$cas" 2>&1)"
  if grep -q "id: '$attendu'" <<< "$sortie"; then
    echo "OK      $nom"
  else
    echo "ECHEC   $nom"
    echecs=$((echecs + 1))
  fi
done
echo "$echecs échec(s)"
[ "$echecs" -eq 0 ]
