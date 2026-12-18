#!/usr/bin/env bash
set -euo pipefail
umask 077
release=${1:?Missing release}
[[ $release =~ ^[0-9a-f]{40}-[0-9]+-[0-9]+$ ]] || exit 2
# Only docker load may consume the archive streamed over SSH.
exec 3<&0
exec </dev/null
state="$HOME/.local/state/cocow"
mkdir -p "$state"
exec 9>"$state/deploy.lock"
flock -w 600 9
cd "$HOME/cocow-sso"
test -s docker-compose.yml || { echo "Missing $PWD/docker-compose.yml" >&2; exit 1; }
root=$(docker info --format '{{.DockerRootDir}}')
available=$(df -B1 --output=avail "$root" | tail -1)
(( available >= 2147483648 )) || { echo 'Less than 2 GiB available for Docker' >&2; exit 1; }
test -s .env || { echo "Missing $PWD/.env" >&2; exit 1; }
candidate=$(mktemp "$state/sso.XXXXXXXX")
trap 'rm -f "$candidate"' EXIT
cat > "$candidate" <<EOF
services:
  sso-server:
    image: cocow/sso-server:$release
    environment:
      SPRING_FLYWAY_BASELINE_ON_MIGRATE: "false"
  sso-frontend:
    image: cocow/sso-frontend:$release
    healthcheck:
      test: ["CMD", "node", "-e", "Promise.all(['http://127.0.0.1:8080/', 'http://sso-server:8080/api/v1/health'].map(async url=>{const r=await fetch(url);if(!r.ok)throw Error()})).then(()=>process.exit(0),()=>process.exit(1))"]
      interval: 5s
      timeout: 4s
      retries: 30
      start_period: 20s
EOF
compose() {
  docker compose -f docker-compose.yml -f "$candidate" "$@"
}
compose config --quiet
db=$(compose ps -q mysql)
test -n "$db" || { echo 'Expected running mysql service' >&2; exit 1; }
volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/mysql"}}{{.Name}}{{end}}{{end}}' "$db")
[[ $volume == cocow-sso_mysql-data ]] || { echo 'Unexpected database volume' >&2; exit 1; }
compose exec -T mysql sh -ec 'export MYSQL_PWD="$MYSQL_PASSWORD"
  mysql -ussouser -D sso -Nse "SELECT COUNT(*) FROM flyway_schema_history WHERE success=1"' | grep -Eq '^[1-9][0-9]*$' || {
  echo 'Check the MySQL connection and Flyway history' >&2
  exit 1
}
directory=$(mktemp -d "$state/sso-$release.XXXXXXXX")
compose exec -T mysql sh -ec 'export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"
  exec mysqldump -uroot --single-transaction --quick --no-tablespaces --set-gtid-purged=OFF sso' \
  | gzip -1 > "$directory/sso.partial"
gzip -t "$directory/sso.partial"
gzip -dc "$directory/sso.partial" | tail -n 5 | grep -q '^-- Dump completed'
mv "$directory/sso.partial" "$directory/sso.sql.gz"
(cd "$directory" && sha256sum sso.sql.gz > SHA256SUMS)
docker image load <&3
exec 3<&-
docker image inspect --format '{{.Id}}' "cocow/sso-server:$release" "cocow/sso-frontend:$release"
compose up -d --no-deps --no-build --pull never --wait --wait-timeout 210 sso-server sso-frontend
mv "$candidate" "$state/sso.yaml"
printf '%s\tready\tsso\t%s\n' "$(date -u +%FT%TZ)" "$release" >> "$state/history.tsv"
