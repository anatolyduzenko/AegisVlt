#!/bin/sh
# Shows what AegisVlt does, step by step. Runs in the demo container.
set -eu

step() { printf '\n==> %s\n' "$1"; }

# show prints a command, then runs it.
show() {
	printf '$ %s\n' "$*"
	"$@"
}

# set_password stores a value. It goes through stdin, never through an
# argument.
set_password() {
	printf '$ echo %s | aegisvlt secret set -p %s -e prod DB_PASSWORD\n' "$1" "$project"
	echo "$1" | aegisvlt secret set -p "$project" -e prod DB_PASSWORD
}

run_command() {
	# Not with show, which would lose the quotes.
	printf "$ aegisvlt run -p %s -e prod -- sh -c 'env | grep ^DB_'\n" "$project"
	aegisvlt run -p "$project" -e prod -- sh -c 'env | grep ^DB_'
}

# Every run uses its own project, so the demo can be repeated.
run=$(date +%s)
project="shop-$run"
admin="alice-$run"

tries=0
until curl -fs -o /dev/null "$AEGISVLT_SERVER/readyz"; do
	tries=$((tries + 1))
	if [ "$tries" -ge 60 ]; then
		echo "the server is not ready; see: docker compose -f deploy/demo/compose.yaml logs server" >&2
		exit 1
	fi
	sleep 0.5
done

step "Create an admin token, on the server's side"
echo "\$ aegisvlt-server admin-token create --name $admin --ttl 1h"
AEGISVLT_ADMIN_TOKEN=$(aegisvlt-server admin-token create --name "$admin" --ttl 1h)
export AEGISVLT_ADMIN_TOKEN
echo "(kept in AEGISVLT_ADMIN_TOKEN)"

step "Create a project, an environment and a secret"
show aegisvlt project create "$project"
show aegisvlt env create -p "$project" prod
set_password not-a-real-password-1

step "What Postgres stores"
echo "The name is readable, the value is not:"
psql "$AEGISVLT_DATABASE_URL" -X -q -P pager=off -v project="$project" <<'SQL'
select s.name, s.version, encode(s.ciphertext, 'hex') as ciphertext
from secret_entries s
join environments e on e.id = s.environment_id
join projects p on p.id = e.project_id
where p.name = :'project';
SQL

step "Get a short-lived OIDC token, as a CI job would"
AEGISVLT_OIDC_TOKEN=$(curl -fsS -d "{\"aud\":\"aegisvlt-demo\",\"sub\":\"demo-job\"}" http://issuer:9000/token)
export AEGISVLT_OIDC_TOKEN
echo "(from the test issuer, kept in AEGISVLT_OIDC_TOKEN)"

step "Run a command with the secret"
run_command

step "Change the secret and run again"
set_password not-a-real-password-2
run_command

step "Roll back and run again"
show aegisvlt secret rollback -p "$project" -e prod --to 1
run_command

step "History"
show aegisvlt secret history -p "$project" -e prod

printf '\nDone. Remove the demo with:\n  docker compose -f deploy/demo/compose.yaml down -v\n'
