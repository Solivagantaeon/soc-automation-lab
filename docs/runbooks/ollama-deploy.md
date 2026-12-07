# Runbook: Connect Ollama to n8n

The advisory review calls Ollama through a private HTTPS gateway. Start with the v1.0 n8n deployment. The pilot used Ollama `0.40.17` and `qwen2.5:1.5b`. [n8n deployment](n8n-deploy.md) · [Triage workflow](n8n-triage.md#11-ollama-advisory-review)

## 1. Install Ollama on Windows

Use this section to set up a standalone Windows test instance. Check the Windows version, GPU driver requirements if using GPU acceleration, and free space for the application and model. [Ollama for Windows](https://docs.ollama.com/windows) · [Qwen2.5 1.5B](https://ollama.com/library/qwen2.5:1.5b)

1. Open the release page, expand **Assets**, and download `OllamaSetup.exe`. In Edge, press **Ctrl+J** to check download progress. [Ollama 0.34.1 release](https://github.com/ollama/ollama/releases/tag/v0.34.1)
2. Open the downloaded file with your regular Windows account and select **Install**.

   ![Ollama 0.34.1 setup window with the Install button](../images/ollama/ollama-03-windows-setup.png)

3. Wait for setup to finish. Ollama starts in the background. Launch **Ollama** from **Start** if needed. If the **Apps** screen opens, continue to the PowerShell check.

   ![Ollama desktop app open on the Apps screen](../images/ollama/ollama-04-windows-desktop-app.png)

4. Open a new PowerShell window from **Start**. Check the executable and the reported version.

   ```powershell
   Get-Command ollama.exe | Select-Object -ExpandProperty Source
   ollama --version
   ```

   ![PowerShell showing ollama --version reporting 0.40.17](../images/ollama/ollama-05-windows-version-check.png)

The screenshots are from a test VM. That VM was updated from `0.34.1` to `0.40.17` immediately after installation.

## 2. Verify the local Ollama API

Run these commands on the Windows instance. Keep the listener on loopback for the standalone test and use the exact model tag selected in n8n. [Ollama model listing API](https://docs.ollama.com/api/tags)

```powershell
Get-NetTCPConnection -LocalPort 11434 -State Listen | Select-Object LocalAddress, LocalPort
curl.exe --noproxy '*' --fail --max-time 5 http://127.0.0.1:11434/api/version
ollama pull qwen2.5:1.5b
curl.exe --noproxy '*' --fail --max-time 5 http://127.0.0.1:11434/api/tags
```

Check that the listener uses a loopback address, `/api/version` returns the running version, and `/api/tags` lists `qwen2.5:1.5b`. If you start the server manually, quit the tray instance first, set `$env:OLLAMA_HOST = '127.0.0.1:11434'` and run `ollama serve` in a dedicated PowerShell window. Run the checks in a second window.

Send a synthetic prompt to the chat endpoint. `stream = $false` requests a single JSON response. Expect `done = true` and a populated `message.content`. The first request may take longer while Ollama loads the model. [Ollama chat API](https://docs.ollama.com/api/chat)

```powershell
$body = @{
    model = 'qwen2.5:1.5b'
    messages = @(@{ role = 'user'; content = 'Reply with exactly OLLAMA_OK.' })
    stream = $false
} | ConvertTo-Json -Depth 4 -Compress

$reply = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/chat' `
    -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 120
$reply | Select-Object model, done, done_reason
$reply.message.content
```

## 3. Connect n8n to the gateway

### Gateway interface

Request the private HTTPS base URL and bearer token from the lab administrator. The gateway must present a server certificate valid for the host in that URL. For a private issuer, request the CA's public PEM certificate and SHA-256 fingerprint through a trusted channel.

The gateway restricts access to the configured n8n sources and checks the bearer token. It forwards the Ollama requests for model discovery and advisory inference.

| Request | Used by n8n for | Expected response |
|---|---|---|
| `GET /api/tags` | Credential check and model discovery | `200` with `qwen2.5:1.5b` in `models` |
| `POST /api/chat` | `Review with Ollama` | Ollama chat response with `message.content`, `done` and `done_reason` |

Keep the token in the n8n credential and redact authentication headers in gateway logs. Use the approved gateway for any request containing alert data. See the [repository security policy](../../SECURITY.md).

### Trust a private CA

Both `n8n-main` and `n8n-worker` need DNS resolution, route access and TLS trust for the gateway. The editor tests the credential through `n8n-main`. In this queue deployment `OFFLOAD_MANUAL_EXECUTIONS_TO_WORKERS` is `true`, so the worker executes the manual replay as well as queued production runs. [n8n deployment](n8n-deploy.md) · [n8n queue mode](https://docs.n8n.io/hosting/scaling/queue-mode/)

For a private CA, compare the certificate fingerprint with the one supplied by the administrator. Use the source directory of an existing custom CA mount if present. The commands below create the directory for a new mount in the repository's deployment layout. The container user needs write access to this directory to prepare the certificate store. [n8n custom CA configuration](https://docs.n8n.io/hosting/configuration/configuration-examples/custom-certificate-authority/)

```bash
openssl x509 -in /path/to/ollama-gateway-ca.crt -noout -fingerprint -sha256
cd /opt/n8n
sudo install -d -m 0755 -o 1000 -g 1000 custom-certificates
sudo install -m 0644 /path/to/ollama-gateway-ca.crt custom-certificates/ollama-gateway-ca.crt
```

For a new mount, add this entry to the existing `volumes` list of both `n8n-main` and `n8n-worker` in `compose.yml`.

```yaml
- ./custom-certificates:/opt/custom-certificates
```

Apply the mount from `/opt/n8n` during a maintenance window, then confirm both containers are healthy and can read the certificate.

```bash
sudo docker compose config -q
sudo docker compose up -d --no-deps --force-recreate --wait n8n-main n8n-worker
sudo docker compose ps n8n-main n8n-worker
sudo docker compose exec -T n8n-main test -r /opt/custom-certificates/ollama-gateway-ca.crt
sudo docker compose exec -T n8n-worker test -r /opt/custom-certificates/ollama-gateway-ca.crt
```

### Set the Ollama credential

Create an **Ollama** credential and select it in the native **Review with Ollama** node. Use the gateway root URL, including its configured port if required. n8n appends the API paths and sends the key in the `Authorization` header. [n8n Ollama credential](https://docs.n8n.io/integrations/builtin/credentials/ollama/)

| Field | Value |
|---|---|
| **Base URL** | The gateway HTTPS URL from the administrator. Example `https://ollama-gateway.example.invalid`. |
| **API Key** | The gateway bearer token value. n8n adds the `Bearer` scheme. |
| **Allowed HTTP Request Domains** | Where available, select **Specific Domains** and enter the gateway host. |
| **Model** | `qwen2.5:1.5b` in the workflow node. |

## 4. Verify the integration

1. Save and test the credential in the editor. Open **Review with Ollama** and confirm the model is listed.
2. Run the [manual workflow replay](n8n-triage.md#manual-replay) with a synthetic alert. Inspect the worker execution, the review audit row and the `[OLLAMA REVIEW]` block on the TheHive alert.
3. Compare the deterministic decision and the model's recommendation with the [recorded lab results](n8n-triage.md#lab-results). The deterministic outcome controls delivery. The recommendation helps the analyst decide whether to promote the alert to a case.

## Troubleshooting

| Symptom | Check or fix |
|---|---|
| Windows setup reports corrupted files | Download a fresh installer from the release page. Check **Properties → Size**. The `0.34.1` installer is 1,570,506,608 bytes. |
| PowerShell cannot find `ollama` | Start a new PowerShell window from **Start** and run `Get-Command ollama.exe`. |
| Gateway request times out | Check DNS resolution and permitted network access from `n8n-main` and `n8n-worker`. |
| TLS verification fails | Check the gateway hostname, the issuer certificate and the CA mount in both containers. |
| Gateway responds with `401` or `403` | Check the stored bearer token and the allowed source for the service that made the request. |
| Model is missing | Check the model list on the Ollama instance and use the exact tag in n8n. |
| Credential test succeeds and the replay fails | Check network access and TLS trust in `n8n-worker`, then inspect the [review status](n8n-triage.md#interpret-the-review). |
