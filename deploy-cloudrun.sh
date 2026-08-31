#!/usr/bin/env bash
# deploy-cloudrun.sh — deploy the OAuth-enabled Huckleberry MCP server.
#
# Generates a consent secret, stores it in Secret Manager, and deploys.
# The secret is piped via stdin, so it never lands in shell history or in
# `ps` output. It is printed to your terminal exactly once — save it in your
# password manager, because you type it at the consent screen when connecting.
#
#   ./deploy-cloudrun.sh

set -euo pipefail
cd "$(dirname "$0")"

BOLD=$'\033[1m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RESET=$'\033[0m'

SERVICE="huckleberry-mcp"
REGION="europe-west4"
SECRET_NAME="huckleberry-mcp-consent"
SERVICE_URL="https://huckleberry-mcp-390216270852.europe-west4.run.app"

PROJECT=$(gcloud config get-value project 2>/dev/null)
[[ -n "$PROJECT" ]] || { echo "No gcloud project set. Run: gcloud config set project <id>" >&2; exit 1; }

echo
echo "${BOLD}Deploying $SERVICE to $REGION (project $PROJECT)${RESET}"
echo

# --- consent secret ----------------------------------------------------------
echo "${BOLD}1. Consent secret${RESET}"
read -r -p "Generate a NEW consent secret? Existing connections will break. [y/N]: " regen

if [[ "$regen" == "y" || "$regen" == "Y" ]]; then
    SECRET=$(openssl rand -base64 48 | tr -d '\n')

    gcloud services enable secretmanager.googleapis.com --project "$PROJECT" --quiet

    if gcloud secrets describe "$SECRET_NAME" --project "$PROJECT" >/dev/null 2>&1; then
        printf '%s' "$SECRET" | gcloud secrets versions add "$SECRET_NAME" \
            --data-file=- --project "$PROJECT" --quiet
    else
        printf '%s' "$SECRET" | gcloud secrets create "$SECRET_NAME" \
            --data-file=- --replication-policy=automatic --project "$PROJECT" --quiet
    fi

    # Let the Cloud Run runtime service account read it.
    PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
    gcloud secrets add-iam-policy-binding "$SECRET_NAME" \
        --member="serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com" \
        --role=roles/secretmanager.secretAccessor \
        --project "$PROJECT" --quiet >/dev/null

    echo
    echo "${YELLOW}${BOLD}SAVE THIS NOW — it is shown once:${RESET}"
    echo "${BOLD}$SECRET${RESET}"
    echo "${YELLOW}You type it at the consent screen when adding the connector.${RESET}"
    echo
    read -r -p "Saved it to your password manager? Press Enter to continue… " _
else
    gcloud secrets describe "$SECRET_NAME" --project "$PROJECT" >/dev/null 2>&1 \
        || { echo "No existing secret '$SECRET_NAME'. Re-run and choose to generate one." >&2; exit 1; }
    echo "Reusing the existing secret."
fi

# --- deploy ------------------------------------------------------------------
echo
echo "${BOLD}2. Deploying${RESET}"
gcloud run deploy "$SERVICE" \
    --source . \
    --region "$REGION" \
    --project "$PROJECT" \
    --allow-unauthenticated \
    --update-env-vars "MCP_HTTP_MODE=1,SERVER_URL=$SERVICE_URL" \
    --update-secrets "MCP_AUTH_TOKEN=${SECRET_NAME}:latest"
    # NB: --update-* merges. --set-* would REPLACE the whole environment and
    # silently drop HUCKLEBERRY_EMAIL / HUCKLEBERRY_PASSWORD.

# --- verify ------------------------------------------------------------------
echo
echo "${BOLD}3. Verifying${RESET}"
meta=$(curl -sS --retry 5 --retry-delay 3 --retry-all-errors \
    -o /dev/null -w '%{http_code}' "$SERVICE_URL/.well-known/oauth-protected-resource")
echo "  protected-resource metadata (want 200): $meta"

unauth=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$SERVICE_URL/mcp" \
    -H 'Content-Type: application/json' -d '{}')
echo "  /mcp unauthenticated (want 401):        $unauth"

echo
if [[ "$meta" == "200" && "$unauth" == "401" ]]; then
    echo "${GREEN}${BOLD}Deployed and verified.${RESET} Add this connector in claude.ai:"
    echo "    ${BOLD}$SERVICE_URL/mcp${RESET}"
else
    echo "${YELLOW}Deployed, but the checks did not come back as expected.${RESET}"
    echo "Inspect logs with:"
    echo "    gcloud run services logs read $SERVICE --region $REGION --project $PROJECT"
fi
echo
