# Ollama – local advisory review for SOC alerts

## Role in the pipeline

The optional pilot starts from the v1.0 n8n workflow. It asks a local model for a second opinion on the built TheHive alert and its observables. The review adds a recommendation, evidence references and an analyst next step. n8n's deterministic decision controls alert delivery. The analyst decides whether to open a case.

Wazuh → n8n enrichment and decision → **Ollama review** → TheHive alert

## Connect the pilot

n8n uses a private HTTPS gateway that accepts the configured n8n sources and requires a bearer token. The gateway provides `GET /api/tags` for model discovery and `POST /api/chat` for the native Ollama node. The pilot uses `qwen2.5:1.5b`.

1. Verify the Ollama API and model on a standalone instance. [Local API check](../../docs/runbooks/ollama-deploy.md#2-verify-the-local-ollama-api)
2. Configure the gateway URL, TLS trust and bearer credential in n8n. [Ollama API setup](../../docs/runbooks/ollama-deploy.md#3-connect-n8n-to-the-gateway)
3. Add the review node to the pilot workflow and bind the credential. [Node settings](../../docs/runbooks/n8n-triage.md#node-review-with-ollama)

## Verify it works

Test the saved credential and check that `qwen2.5:1.5b` appears in the model list. Run the synthetic replay and inspect the worker execution, review audit row and TheHive alert. [Manual replay](../../docs/runbooks/n8n-triage.md#manual-replay)

## Troubleshooting

For a credential error, check the gateway route, certificate and token. For `ollama:pending_review`, inspect the child execution and the parent handoff. [Gateway troubleshooting](../../docs/runbooks/ollama-deploy.md#troubleshooting) · [Review statuses](../../docs/runbooks/n8n-triage.md#interpret-the-review)

## Decisions and evidence

- [n8n Code node scripts](../../soar/n8n/nodes/ollama/)
- [Architecture and network boundary](../../docs/architecture/architecture.md#ollama-pilot)
- [Recorded test results](../../docs/runbooks/n8n-triage.md#lab-results)
