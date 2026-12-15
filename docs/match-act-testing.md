# Testing Match & Act

## Automated checks

Run from the repository root:

```bash
cargo test --locked -- --test-threads=1
cargo clippy --all-targets --locked -- -D warnings
cargo build --locked
python3 scripts/match-act-playground.py --browser
```

The playground runs Glassgate inside an isolated Docker container with its own configuration and a local test upstream. It does not stop an existing Glassgate service, install a CA, or change the host firewall. Requires Docker, `curl`, and Python; `--browser` also requires Python Playwright with Chromium and Firefox installed.

## Interactive inspector and curl examples

In terminal 1:

```bash
python3 scripts/match-act-playground.py --serve
```

The script prints the temporary token-file path and keeps the playground running until Ctrl-C (pass `--state-dir <path>` to preserve settings across restarts). Open `http://127.0.0.1:19090` and enter that token.

In terminal 2, set `TOKEN_FILE` to the printed path:

```bash
TOKEN_FILE=/tmp/gg-match-act-REPLACE_ME/cfg/creds/ui.token
TOKEN=$(tr -d '\n' < "$TOKEN_FILE")
API=http://127.0.0.1:19090
PROXY=http://127.0.0.1:19080
UPSTREAM=http://127.0.0.1:19191/demo
```

### Request-side local response (upstream never receives the request)

```bash
curl -sS "$API/api/rewrites" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{
    "name":"Local demo","enabled":true,"action":"respond",
    "direction":"request","part":"body","match_type":"plain","pattern":"LOCAL",
    "local_response":{"status":202,"headers":[["content-type","application/json"],["x-demo","local"]],"body":"{\"local\":true}"}
  }'
curl -i --noproxy '' -x "$PROXY" "$UPSTREAM" --data 'LOCAL'
# Expected: HTTP 202, x-demo: local, {"local":true}, x-glassgate-flow-id.
```

### Response-side local response (upstream runs, client receives local reply)

```bash
curl -sS "$API/api/rewrites" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{
    "name":"Edited reply","enabled":true,"action":"respond",
    "direction":"response","part":"body","match_type":"plain","pattern":"original",
    "local_response":{"status":201,"headers":[["content-type","application/json"]],"body":"{\"reply\":\"edited\"}"}
  }'
curl -i --noproxy '' -x "$PROXY" "$UPSTREAM" --data 'hello'
# Expected: HTTP 201 and {"reply":"edited"}; the Response tab shows both the captured upstream HTTP 200 and the delivered HTTP 201 response.
```

### Reject invalid framing headers

```bash
curl -i "$API/api/rewrites" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{
    "name":"Invalid framing","enabled":true,"action":"respond",
    "direction":"request","part":"body","pattern":"bad",
    "local_response":{"status":200,"headers":[["content-length","999"]],"body":"x"}
  }'
# Expected: HTTP 400. Glassgate manages response framing and content encoding.
```

### Override a single captured flow's category

```bash
curl -sS "$API/api/flows?limit=20" -H "Authorization: Bearer $TOKEN"
FLOW_ID=fl-REPLACE_WITH_CAPTURED_ID
curl -sS "$API/api/flows/$FLOW_ID/classification" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"category":"ai_inference"}'
```

This updates only that captured flow, persists its category with `classification_source: user`, and does not create a host-wide rule.

## Scope and limits

- Custom local responses are HTTP responses, not gRPC/MQTT/WebSocket frame generators.
- Captured body previews may be truncated, and decoded previews are not automatically re-encoded.
- Streaming `block`-only rules continue to inspect chunks in flight; response-side local responses buffer the upstream response when a response-body match is required.
