#!/usr/bin/env bash
# CodeGuardian AI - repeatable Azure deployment (rg-codeguardian, Central India).
#
# Creates: Log Analytics + App Insights, ACR, user-assigned managed identity, Azure OpenAI (+ chat and
# embedding deployments), Azure AI Search, Cosmos DB (NoSQL, Entra-only), Storage (reports blob +
# workspace file share), Key Vault (RBAC), Container Apps environment and 10 container apps.
# Only the orchestrator gets external ingress; agents and MCP servers are internal-only.
#
# Usage:  az login && GITHUB_TOKEN=... GITHUB_WRITE_TOKEN=... GITHUB_WEBHOOK_SECRET=... ./infra/deploy.sh
# Re-running is safe: every step is create-or-update.
set -euo pipefail

PREFIX="${PREFIX:-codeguardian}"
RG="${RG:-rg-codeguardian}"
LOCATION="${LOCATION:-centralindia}"
OPENAI_LOCATION="${OPENAI_LOCATION:-$LOCATION}"   # pick a region with model capacity if needed
SUFFIX="${SUFFIX:-$(echo -n "$(az account show --query id -o tsv)$RG" | sha1sum | cut -c1-6)}"
ACR="${PREFIX}acr${SUFFIX}"
KV="${PREFIX:0:10}-kv-${SUFFIX}"
STORAGE="${PREFIX:0:12}st${SUFFIX}"
COSMOS="${PREFIX}-cosmos-${SUFFIX}"
SEARCH="${PREFIX}-search-${SUFFIX}"
OPENAI="${PREFIX}-openai-${SUFFIX}"
IDENTITY="id-${PREFIX}"
ENV_NAME="cae-${PREFIX}"
LAW="log-${PREFIX}"
APPI="appi-${PREFIX}"
IMAGE_TAG="${IMAGE_TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%s)}"
CHAT_MODEL="${CHAT_MODEL:-gpt-4o}"; CHAT_VERSION="${CHAT_VERSION:-2024-08-06}"
EMBED_MODEL="${EMBED_MODEL:-text-embedding-3-small}"; EMBED_VERSION="${EMBED_VERSION:-1}"
GEN_DIR="$(dirname "$0")/.generated"; mkdir -p "$GEN_DIR"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
az config set extension.use_dynamic_install=yes_without_prompt >/dev/null 2>&1

log "Resource group $RG ($LOCATION)"
az group create -n "$RG" -l "$LOCATION" -o none

log "Observability: Log Analytics + Application Insights"
az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOCATION" -o none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
LAW_RES=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)
az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOCATION" --workspace "$LAW_RES" -o none
APPI_CS=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv)

log "Managed identity $IDENTITY"
az identity create -g "$RG" -n "$IDENTITY" -o none
ID_RES=$(az identity show -g "$RG" -n "$IDENTITY" --query id -o tsv)
ID_CLIENT=$(az identity show -g "$RG" -n "$IDENTITY" --query clientId -o tsv)
ID_PRINCIPAL=$(az identity show -g "$RG" -n "$IDENTITY" --query principalId -o tsv)

log "Container Registry $ACR (admin disabled)"
az acr create -g "$RG" -n "$ACR" --sku Basic --admin-enabled false -o none
ACR_ID=$(az acr show -n "$ACR" --query id -o tsv); ACR_SERVER=$(az acr show -n "$ACR" --query loginServer -o tsv)

log "Azure OpenAI $OPENAI ($OPENAI_LOCATION) + deployments"
az cognitiveservices account create -g "$RG" -n "$OPENAI" -l "$OPENAI_LOCATION" --kind OpenAI --sku S0 \
  --custom-domain "$OPENAI" --yes -o none
az cognitiveservices account update -g "$RG" -n "$OPENAI" --set properties.disableLocalAuth=true -o none
for spec in "$CHAT_MODEL:$CHAT_VERSION:30" "$EMBED_MODEL:$EMBED_VERSION:60"; do
  IFS=: read -r model version capacity <<<"$spec"
  az cognitiveservices account deployment create -g "$RG" -n "$OPENAI" --deployment-name "$model" \
    --model-name "$model" --model-version "$version" --model-format OpenAI \
    --sku-name GlobalStandard --sku-capacity "$capacity" -o none || echo "deployment $model exists / adjust capacity"
done
OPENAI_ID=$(az cognitiveservices account show -g "$RG" -n "$OPENAI" --query id -o tsv)
OPENAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$OPENAI" --query properties.endpoint -o tsv)

log "Azure AI Search $SEARCH (Entra ID auth)"
az search service create -g "$RG" -n "$SEARCH" -l "$LOCATION" --sku basic --auth-options aadOrApiKey \
  --aad-auth-failure-mode http401WithBearerChallenge -o none
SEARCH_ID=$(az search service show -g "$RG" -n "$SEARCH" --query id -o tsv)

log "Cosmos DB $COSMOS (local auth disabled) + database/containers"
az cosmosdb create -g "$RG" -n "$COSMOS" --locations regionName="$LOCATION" --disable-local-auth true -o none
az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n codeguardian -o none
for c in scans findings feedback overrides audit; do
  az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n "$c" -p /repo -o none
done
COSMOS_ENDPOINT=$(az cosmosdb show -g "$RG" -n "$COSMOS" --query documentEndpoint -o tsv)
COSMOS_ID=$(az cosmosdb show -g "$RG" -n "$COSMOS" --query id -o tsv)

log "Storage $STORAGE: reports container + workspace file share"
az storage account create -g "$RG" -n "$STORAGE" -l "$LOCATION" --sku Standard_LRS --kind StorageV2 \
  --min-tls-version TLS1_2 --allow-blob-public-access false -o none
STORAGE_ID=$(az storage account show -g "$RG" -n "$STORAGE" --query id -o tsv)
STORAGE_KEY=$(az storage account keys list -g "$RG" -n "$STORAGE" --query '[0].value' -o tsv)
az storage container create --account-name "$STORAGE" --account-key "$STORAGE_KEY" -n reports -o none
az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n workspace --quota 100 -o none

log "Key Vault $KV (RBAC) + secrets"
az keyvault create -g "$RG" -n "$KV" -l "$LOCATION" --enable-rbac-authorization true -o none
KV_ID=$(az keyvault show -n "$KV" --query id -o tsv); KV_URI=$(az keyvault show -n "$KV" --query properties.vaultUri -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)
[ -n "$ME" ] && az role assignment create --assignee "$ME" --role "Key Vault Secrets Officer" --scope "$KV_ID" -o none 2>/dev/null || true
put_secret() {  # keep an existing value unless a new one is provided
  local name="$1" value="$2"
  if [ -n "$value" ]; then az keyvault secret set --vault-name "$KV" -n "$name" --value "$value" -o none
  elif ! az keyvault secret show --vault-name "$KV" -n "$name" -o none 2>/dev/null; then
    az keyvault secret set --vault-name "$KV" -n "$name" --value "$(openssl rand -hex 32)" -o none
  fi
}
for i in 1 2 3 4 5 6; do az keyvault secret list --vault-name "$KV" -o none 2>/dev/null && break; sleep 10; done  # RBAC propagation
put_secret github-token "${GITHUB_TOKEN:-}"
put_secret github-write-token "${GITHUB_WRITE_TOKEN:-}"
put_secret github-webhook-secret "${GITHUB_WEBHOOK_SECRET:-}"
put_secret a2a-shared-token ""
put_secret cg-api-key "${CG_API_KEY:-}"

log "Least-privilege role assignments for $IDENTITY"
assign() { az role assignment create --assignee-object-id "$ID_PRINCIPAL" --assignee-principal-type ServicePrincipal \
             --role "$1" --scope "$2" -o none 2>/dev/null || true; }
assign "Cognitive Services OpenAI User" "$OPENAI_ID"
assign "Search Index Data Contributor" "$SEARCH_ID"
assign "Storage Blob Data Contributor" "$STORAGE_ID"
assign "Key Vault Secrets User" "$KV_ID"
assign "AcrPull" "$ACR_ID"
az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --scope "/" --principal-id "$ID_PRINCIPAL" \
  --role-definition-id 00000000-0000-0000-0000-000000000002 -o none 2>/dev/null || true  # Cosmos DB Built-in Data Contributor

log "Build image in ACR: $ACR_SERVER/codeguardian:$IMAGE_TAG"
az acr build -r "$ACR" -t "codeguardian:$IMAGE_TAG" -t "codeguardian:latest" "$(dirname "$0")/.." -o none
IMAGE="$ACR_SERVER/codeguardian:$IMAGE_TAG"

log "Container Apps environment $ENV_NAME + workspace storage"
az containerapp env create -g "$RG" -n "$ENV_NAME" -l "$LOCATION" --logs-workspace-id "$LAW_ID" \
  --logs-workspace-key "$LAW_KEY" -o none
az containerapp env storage set -g "$RG" -n "$ENV_NAME" --storage-name workspace --azure-file-account-name "$STORAGE" \
  --azure-file-account-key "$STORAGE_KEY" --azure-file-share-name workspace --access-mode ReadWrite -o none
ENV_ID=$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query id -o tsv)
ENV_DOMAIN=$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query properties.defaultDomain -o tsv)
internal_url() { echo "https://$1.internal.$ENV_DOMAIN"; }
ORCH_URL="https://ca-orchestrator.$ENV_DOMAIN"

deploy_app() {  # name service external(true|false) mount_workspace(true|false) max_replicas
  local name="$1" service="$2" external="$3" mount="$4" max="$5" file="$GEN_DIR/$1.yaml"
  cat >"$file" <<YAML
location: $LOCATION
identity:
  type: UserAssigned
  userAssignedIdentities:
    $ID_RES: {}
properties:
  managedEnvironmentId: $ENV_ID
  configuration:
    activeRevisionsMode: Single
    ingress:
      external: $external
      targetPort: 8000
      transport: auto
      allowInsecure: false
    registries:
      - server: $ACR_SERVER
        identity: $ID_RES
    secrets:
      - {name: github-token, keyVaultUrl: "${KV_URI}secrets/github-token", identity: $ID_RES}
      - {name: github-write-token, keyVaultUrl: "${KV_URI}secrets/github-write-token", identity: $ID_RES}
      - {name: github-webhook-secret, keyVaultUrl: "${KV_URI}secrets/github-webhook-secret", identity: $ID_RES}
      - {name: a2a-shared-token, keyVaultUrl: "${KV_URI}secrets/a2a-shared-token", identity: $ID_RES}
      - {name: cg-api-key, keyVaultUrl: "${KV_URI}secrets/cg-api-key", identity: $ID_RES}
  template:
    containers:
      - name: $name
        image: $IMAGE
        resources: {cpu: 1.0, memory: 2Gi}
        env:
          - {name: CG_SERVICE, value: $service}
          - {name: PORT, value: "8000"}
          - {name: AZURE_CLIENT_ID, value: $ID_CLIENT}
          - {name: AZURE_OPENAI_ENDPOINT, value: "$OPENAI_ENDPOINT"}
          - {name: AZURE_OPENAI_CHAT_DEPLOYMENT, value: $CHAT_MODEL}
          - {name: AZURE_OPENAI_EMBEDDING_DEPLOYMENT, value: $EMBED_MODEL}
          - {name: AZURE_SEARCH_ENDPOINT, value: "https://$SEARCH.search.windows.net"}
          - {name: COSMOS_ENDPOINT, value: "$COSMOS_ENDPOINT"}
          - {name: BLOB_ACCOUNT_URL, value: "https://$STORAGE.blob.core.windows.net"}
          - {name: APPLICATIONINSIGHTS_CONNECTION_STRING, value: "$APPI_CS"}
          - {name: CG_PUBLIC_BASE_URL, value: "$ORCH_URL"}
          - {name: GITHUB_TOKEN, secretRef: github-token}
          - {name: GITHUB_WRITE_TOKEN, secretRef: github-write-token}
          - {name: GITHUB_WEBHOOK_SECRET, secretRef: github-webhook-secret}
          - {name: A2A_SHARED_TOKEN, secretRef: a2a-shared-token}
          - {name: CG_API_KEY, secretRef: cg-api-key}
          - {name: A2A_URL_REPO_SCANNER, value: "$(internal_url ca-repo-scanner)"}
          - {name: A2A_URL_CODE_VALIDATION, value: "$(internal_url ca-code-validation)"}
          - {name: A2A_URL_REPORT_GENERATOR, value: "$(internal_url ca-report-generator)"}
          - {name: A2A_URL_REPORT_VALIDATION, value: "$(internal_url ca-report-validation)"}
          - {name: A2A_URL_PR_GATE, value: "$(internal_url ca-pr-gate)"}
          - {name: MCP_URL_REPO, value: "$(internal_url ca-repo-mcp)"}
          - {name: MCP_URL_ANALYSIS, value: "$(internal_url ca-analysis-mcp)"}
          - {name: MCP_URL_GITHUB, value: "$(internal_url ca-github-mcp)"}
          - {name: MCP_URL_REPORT, value: "$(internal_url ca-report-mcp)"}
YAML
  if [ "$mount" = true ]; then
    cat >>"$file" <<YAML
        volumeMounts:
          - {volumeName: workspace, mountPath: /workspace}
    volumes:
      - {name: workspace, storageType: AzureFile, storageName: workspace}
YAML
  fi
  cat >>"$file" <<YAML
    scale:
      minReplicas: 1
      maxReplicas: $max
YAML
  if az containerapp show -g "$RG" -n "$name" -o none 2>/dev/null; then
    az containerapp update -g "$RG" -n "$name" --yaml "$file" -o none
  else
    az containerapp create -g "$RG" -n "$name" --yaml "$file" -o none
  fi
  echo "  deployed $name ($service, external=$external)"
}

log "Container apps (internal: agents + MCP servers; external: orchestrator)"
deploy_app ca-repo-mcp        repo-mcp          false true  5
deploy_app ca-analysis-mcp    analysis-mcp      false true  5
deploy_app ca-github-mcp      github-mcp        false false 3
deploy_app ca-report-mcp      report-mcp        false false 3
deploy_app ca-repo-scanner    repo-scanner      false false 5
deploy_app ca-code-validation code-validation   false false 3
deploy_app ca-report-generator report-generator false false 3
deploy_app ca-report-validation report-validation false false 3
deploy_app ca-pr-gate         pr-gate           false false 3
# Single orchestrator replica: LangGraph checkpoints live in its local SQLite file. Swap in a
# shared checkpointer (e.g. Postgres) before raising maxReplicas.
deploy_app ca-orchestrator    orchestrator      true  false 1

log "Done"
cat <<EOF
Orchestrator:   $ORCH_URL
Webhook URL:    $ORCH_URL/webhooks/github   (secret: Key Vault $KV / github-webhook-secret)
Next steps:
  1. Grant yourself 'Search Service Contributor' + 'Search Index Data Contributor' on $SEARCH, then build the RAG index:
       AZURE_OPENAI_ENDPOINT=$OPENAI_ENDPOINT AZURE_SEARCH_ENDPOINT=https://$SEARCH.search.windows.net codeguardian ingest
  2. Point the GitHub App webhook (pull_request events) at the webhook URL.
  3. Make the 'CodeGuardian AI' check required in branch protection.
EOF
