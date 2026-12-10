#!/usr/bin/env bash
# One-time Google Cloud setup for the CyberView post-quantum probe (services/pq-probe). Paste into Google Cloud Shell
# (https://shell.cloud.google.com, in the browser) after creating a project with billing turned on:
#   PROJECT=<your project id> bash setup-gcp.sh
# It turns on Cloud Run, Artifact Registry and the credentials API, makes an image repository, a deploy account that only
# GitHub Actions on CyberViewTools/CyberView may use (Workload Identity Federation: no key file is ever made), and prints the
# four repository variables and one secret to add on GitHub. Safe to run again.
set -euo pipefail
: "${PROJECT:?set PROJECT to your Google Cloud project id}"
REGION="${REGION:-us-central1}"          # the free tier is counted at us-central1 prices
REPO_GH="CyberViewTools/CyberView"
SA="pq-probe-deploy"
gcloud config set project "$PROJECT" >/dev/null
NUM=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
gcloud services enable run.googleapis.com artifactregistry.googleapis.com iamcredentials.googleapis.com sts.googleapis.com
gcloud artifacts repositories describe cyberview --location "$REGION" >/dev/null 2>&1 || \
  gcloud artifacts repositories create cyberview --repository-format=docker --location "$REGION" --description "CyberView images"
# keep only the two newest images, so storage stays inside the free 0.5 GB
gcloud artifacts repositories set-cleanup-policies cyberview --location "$REGION" --policy=/dev/stdin <<'POL' >/dev/null
[{"name":"keep-2","action":{"type":"Keep"},"mostRecentVersions":{"keepCount":2}},{"name":"delete-old","action":{"type":"Delete"},"condition":{"tagState":"any"}}]
POL
gcloud iam service-accounts describe "$SA@$PROJECT.iam.gserviceaccount.com" >/dev/null 2>&1 || \
  gcloud iam service-accounts create "$SA" --display-name "CyberView pq-probe deploy (GitHub Actions)"
for role in roles/run.admin roles/artifactregistry.writer roles/iam.serviceAccountUser; do
  gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA@$PROJECT.iam.gserviceaccount.com" --role "$role" --condition=None >/dev/null
done
gcloud iam workload-identity-pools describe github --location global >/dev/null 2>&1 || \
  gcloud iam workload-identity-pools create github --location global --display-name "GitHub Actions"
gcloud iam workload-identity-pools providers describe cyberview --location global --workload-identity-pool github >/dev/null 2>&1 || \
  gcloud iam workload-identity-pools providers create-oidc cyberview --location global --workload-identity-pool github \
    --issuer-uri "https://token.actions.githubusercontent.com" \
    --attribute-mapping "google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
    --attribute-condition "assertion.repository=='$REPO_GH' && assertion.ref=='refs/heads/main'"
gcloud iam service-accounts add-iam-policy-binding "$SA@$PROJECT.iam.gserviceaccount.com" --role roles/iam.workloadIdentityUser \
  --member "principalSet://iam.googleapis.com/projects/$NUM/locations/global/workloadIdentityPools/github/attribute.repository/$REPO_GH" >/dev/null
echo
echo "Done. On GitHub (CyberViewTools/CyberView > Settings > Secrets and variables > Actions):"
echo "  Variables:"
echo "    GCP_PROJECT_ID   = $PROJECT"
echo "    GCP_REGION       = $REGION"
echo "    GCP_WIF_PROVIDER = projects/$NUM/locations/global/workloadIdentityPools/github/providers/cyberview"
echo "    GCP_DEPLOY_SA    = $SA@$PROJECT.iam.gserviceaccount.com"
echo "  Secret:"
echo "    PQ_PROBE_KEY     = $(openssl rand -hex 32)"
echo "Then run the 'Post-quantum probe (Cloud Run)' workflow; it prints the service address to add as the variable PQ_PROBE_URL."
