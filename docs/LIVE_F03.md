# A04b operator-run F03 on Gemini Standard free tier

Run this procedure only after the A04b local checks pass and you separately approve this exact LIVE run. Send only sanitized evidence from the isolated synthetic lab. Review Google's free-tier data terms, which describe potential use of submitted data to improve products. In AI Studio, confirm that the dedicated project for the key has Standard free-tier access for `gemini-3.5-flash-lite`, billing disabled, no linked billing account or prepaid credits, and sufficient current quota. Confirm that the CountTokens request is covered by free access. Enter the project number and current limits for requests per minute, tokens per minute and requests per day below. This procedure caps the run at one count request and one inference request, so it requires at least two available requests and room for up to 12,000 observed input tokens. The general controller cap is 12 of each per incident, with a shared 30-second deadline per pair. Zero USD is authorized.

From the checkout, use Bash. Select an unused, approved private Docker network prefix and loopback port for this isolated lab. Confirm the Compose namespace is empty and the four 2.3.0 lab images are cached.

Keep `umask 077`. Bootstrap and broker replacements publish only the mounted pricing and configuration files and the gateway route pointer as `0644`. The gateway's read-only route directory uses `0711` so the container can open the known filename. Host runtime, database, credentials, and other slot source files stay private.

If bootstrap fails before starting the broker, do not proceed to RESET, attestation, fault injection, or LIVE. Preserve the old runtime, sanitized app startup logs, and mounted-path ownership and modes. After confirming that the exact failed project is isolated, has no broker/controller or unresolved operation and is authoritatively `STOPPED`, use the recorded failed config with `.venv/bin/python -m scripts.live_agent --config-json "$failed_rt/config.json" cleanup`, where `failed_rt` is the failed run's runtime path. If authority is uncertain, reconcile through the relay and broker before teardown. Confirm that the LIVE container, network and volume listings are empty, then follow the steps below with a fresh runtime directory. Never change permissions on the failed runtime to make it boot.

For the previous `172.31` / `18080` selection, recheck that all four `172.31.0.0/24` through `172.31.3.0/24` subnets are free and that no listener owns the gateway port. Run the read-only checks before creating a new runtime.

```bash
docker ps -a --filter label=com.docker.compose.project=opsguardian-live --format '{{.Names}}'
docker network ls --filter label=com.docker.compose.project=opsguardian-live --format '{{.Name}}'
docker volume ls --filter label=com.docker.compose.project=opsguardian-live --format '{{.Name}}'
ip -4 route
while IFS= read -r network; do
  docker network inspect --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' "$network"
done < <(docker network ls -q)
ss -ltn 'sport = :18080'
```

```bash
umask 077
rt=$(mktemp -d "$HOME/opsguardian-live.XXXXXXXX")
cfg="$rt/config.json"
sock="$rt/b.sock"
read -r -p 'Approved private Docker prefix (first two octets): ' net
read -r -p 'Approved unused loopback gateway port: ' port
docker ps -a --filter label=com.docker.compose.project=opsguardian-live
docker network ls --filter label=com.docker.compose.project=opsguardian-live
docker volume ls --filter label=com.docker.compose.project=opsguardian-live
image=$(docker image inspect --format '{{.Id}}' opsguardian-lab-app:2.3.0)
.venv/bin/python -m scripts.live_agent --config-json "$cfg" configure \
  --runtime-dir "$rt" --runtime-image-id "$image" --net-prefix "$net" --gateway-port "$port"
.venv/bin/python -m scripts.live_agent --config-json "$cfg" bootstrap
.venv/bin/python -c 'import secrets, sys; from pathlib import Path
root = Path(sys.argv[1])
for role in ("worker", "operator", "stop"):
    with (root / (role + ".token")).open("x") as handle:
        handle.write(secrets.token_urlsafe(32) + "\n")' "$rt"
.venv/bin/python -m scripts.run --config-json "$cfg" --socket "$sock" \
  --worker-token-file "$rt/worker.token" --operator-token-file "$rt/operator.token" \
  --stop-relay-token-file "$rt/stop.token" &
broker_pid=$!
```

Wait for the broker’s startup snapshot. For this fresh lab only, require a reconciled `STOPPED` state at generation 0. Abort on unexpected state, a failed command, or unavailable quota.

```bash
.venv/bin/python -m scripts.reset_lab uds --socket "$sock" \
  --operator-token-file "$rt/operator.token" --expected-generation 0
read -r -p 'Dedicated project number: ' project
read -r -p 'Current quota RPM TPM RPD (space separated): ' rpm tpm rpd
set +x
IFS= read -r -s -p 'Gemini API key: ' private_key
printf '\n'
printf '%s\n' "$private_key" > "$rt/gemini.key"
unset private_key
.venv/bin/python -m scripts.live_agent --config-json "$cfg" attest \
  --project-number "$project" --key-file "$rt/gemini.key" \
  --confirm-billing-disabled-free-tier --rpm "$rpm" --tpm "$tpm" --rpd "$rpd" \
  --count-remaining 1 --generation-remaining 1
.venv/bin/python -m scripts.inject_fault --socket "$sock" \
  --token-file "$rt/operator.token" --scenario config
```

The following command sends the synthetic prompt externally. Run it within 15 minutes of attestation. Allow the monitor to detect the fault and drive the full recovery without intervention. For an emergency STOP, use the relay from a second shell while leaving the broker running.

```bash
.venv/bin/python -m scripts.live_agent --config-json "$cfg" run \
  --authorize-free-run --project-number "$project" --key-file "$rt/gemini.key" \
  --socket "$sock" --worker-token-file "$rt/worker.token"
```

Enter the returned incident ID. Confirm broker `RESOLVED`, independently passing candidate and active receipts, route change and the correct active quote (`total_cents: 2400`). Review the measured input, reported usage and integer reference ledger. The 8,600 micro-USD reservation is an admission estimate. Confirm actual charges separately from provider evidence, if available.

```bash
read -r -p 'Incident ID: ' incident
.venv/bin/python -m scripts.live_agent --config-json "$cfg" evidence --incident "$incident"
curl --noproxy '*' -fsS "http://127.0.0.1:$port/quote" \
  -H 'Content-Type: application/json' -d '{"sku":"P100","quantity":2}'
.venv/bin/python -m runner.relay --socket "$sock" --token-file "$rt/stop.token" \
  --action stop --wait-ack --wait-timeout 30
```

Once the relay shows `STOPPED`, stop the broker and clean up the isolated Compose resources. On `RECOVERY_REQUIRED` or an unacknowledged STOP, preserve the runtime and reconcile through the adopted broker procedure before teardown.

```bash
kill -TERM "$broker_pid"
wait "$broker_pid"
.venv/bin/python -m scripts.live_agent --config-json "$cfg" cleanup
docker ps -a --filter label=com.docker.compose.project=opsguardian-live
docker network ls --filter label=com.docker.compose.project=opsguardian-live
rm -- "$rt/gemini.key"
```

Preserve sanitized local evidence for human review. If eligibility or quota cannot be confirmed, stop at TEST evidence. A timeout or cancellation leaves provider consumption uncertain and can fence the session. Preserve the original ledger and journal for reconciliation.
