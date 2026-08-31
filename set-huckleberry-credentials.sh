#!/usr/bin/env bash
# set-huckleberry-credentials.sh — store the Huckleberry account login in
# Secret Manager and attach it to the Cloud Run service.
#
# Prompts locally and pipes each value via stdin, so nothing lands in shell
# history or `ps` output. Uses --update-secrets, which merges rather than
# replacing the existing environment.
#
#   ./set-huckleberry-credentials.sh

set -euo pipefail
cd "$(dirname "$0")"

BOLD=$'\033[1m'; GREEN=$'\033[32m'; RESET=$'\033[0m'

SERVICE="huckleberry-mcp"
REGION="europe-west4"
EMAIL_SECRET="huckleberry-email"
PASSWORD_SECRET="huckleberry-password"

PROJECT=$(gcloud config get-value project 2>/dev/null)
[[ -n "$PROJECT" ]] || { echo "No gcloud project set." >&2; exit 1; }
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
RUNTIME_SA="serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

echo
echo "${BOLD}Huckleberry account credentials → $SERVICE ($PROJECT)${RESET}"
echo

printf 'Huckleberry email: '
IFS= read -r HB_EMAIL
[[ -n "$HB_EMAIL" ]] || { echo "Email is required." >&2; exit 1; }

printf 'Huckleberry password (hidden): '
IFS= read -rs HB_PASSWORD
echo
[[ -n "$HB_PASSWORD" ]] || { echo "Password is required." >&2; exit 1; }

printf 'Timezone [Europe/Amsterdam]: '
IFS= read -r HB_TZ
HB_TZ="${HB_TZ:-Europe/Amsterdam}"

gcloud services enable secretmanager.googleapis.com --project "$PROJECT" --quiet

store_secret() {
    local name="$1" value="$2"
    if gcloud secrets describe "$name" --project "$PROJECT" >/dev/null 2>&1; then
        printf '%s' "$value" | gcloud secrets versions add "$name" \
            --data-file=- --project "$PROJECT" --quiet >/dev/null
    else
        printf '%s' "$value" | gcloud secrets create "$name" \
            --data-file=- --replication-policy=automatic --project "$PROJECT" --quiet >/dev/null
    fi
    gcloud secrets add-iam-policy-binding "$name" \
        --member="$RUNTIME_SA" --role=roles/secretmanager.secretAccessor \
        --project "$PROJECT" --quiet >/dev/null
}

echo "Storing secrets…"
store_secret "$EMAIL_SECRET" "$HB_EMAIL"
store_secret "$PASSWORD_SECRET" "$HB_PASSWORD"

echo "Attaching to $SERVICE…"
gcloud run services update "$SERVICE" \
    --region "$REGION" --project "$PROJECT" \
    --update-env-vars "HUCKLEBERRY_TIMEZONE=$HB_TZ" \
    --update-secrets "HUCKLEBERRY_EMAIL=${EMAIL_SECRET}:latest,HUCKLEBERRY_PASSWORD=${PASSWORD_SECRET}:latest" \
    --quiet

echo
echo "${BOLD}Environment now on the service:${RESET}"
gcloud run services describe "$SERVICE" --region "$REGION" --project "$PROJECT" \
    --format="value(spec.template.spec.containers[0].env)" | tr ';' '\n' | sed 's/^/  /'

echo
echo "${GREEN}${BOLD}Done.${RESET} Retry a Huckleberry tool call in Claude."
echo
