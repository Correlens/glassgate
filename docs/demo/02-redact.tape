# Glasstap Demo 02 — Add in-flight secret redaction rule & verify masked upstream payload
# Render with: vhs docs/demo/02-redact.tape
Output "docs/demo/02-redact.gif"

Set Shell "bash"
Set FontSize 15
Set Width 1060
Set Height 580
Set Padding 18
Set Theme "Catppuccin Mocha"
Set Framerate 24
Set TypingSpeed 35ms

Hide
Type `DEMO=/tmp/gtap-demo-02; rm -rf $DEMO; mkdir -p $DEMO/bin $DEMO/home $DEMO/cfg $DEMO/cache $DEMO/run`
Enter
Type `cp "$(command -v glasstap || echo $HOME/.local/bin/glasstap)" $DEMO/bin/glasstap && ln -sf $DEMO/bin/glasstap $DEMO/bin/gtap`
Enter
Type `export PATH="$DEMO/bin:$PATH" HOME=$DEMO/home XDG_CONFIG_HOME=$DEMO/home/.config XDG_CACHE_HOME=$DEMO/home/.cache XDG_RUNTIME_DIR=$DEMO/run DBUS_SESSION_BUS_ADDRESS= PS1='$ ' GLASSTAP_NO_CAP_PROBE=1`
Enter
Type `python3 docs/demo/demo_helpers.py http 19992 >/dev/null 2>&1 & MOCK_PID=$!`
Enter
Type `gtap() { command gtap --no-banner --config-dir $DEMO/cfg --cache-dir $DEMO/cache "$@"; }`
Enter
Type `gtap start -d --ui-port 18096 --http-port 18086 --socks-port 0 --transparent-port 0 --strict-ports >/dev/null 2>&1`
Enter
Sleep 1500ms
Type `clear`
Enter
Sleep 400ms
Show

Type `# 1. Add a live in-flight secret redaction rule (hot-reloads daemon)`
Enter
Sleep 300ms
Type `gtap rewrites add --name 'Redact API Key' --action replace --part body --pattern 'sk-live-demo-9f8e7d6c' --replacement '[REDACTED_BY_GLASSTAP]' --json 2>/dev/null | jq '{ok, live_reloaded, rule: .rule.name}'`
Enter
Sleep 2s

Type `# 2. Agent sends payload containing a secret key through Glasstap`
Enter
Sleep 300ms
Type `curl -sS --noproxy '' -x http://127.0.0.1:18086 http://127.0.0.1:19992/v1/upload -H 'Content-Type: application/json' -d '{"agent":"codex","api_key":"sk-live-demo-9f8e7d6c"}' | jq .`
Enter
Sleep 2500ms

Type `# 3. Confirm redaction hit in local audit trail`
Enter
Sleep 300ms
Type `gtap rewrites hits -n 1 --json 2>/dev/null | jq '.hits[0] | {rule_name, action, process, path, count, after_snippet}'`
Enter
Sleep 4s

Hide
Type `gtap stop >/dev/null 2>&1; kill $MOCK_PID 2>/dev/null || true; rm -rf $DEMO`
Enter
Sleep 300ms
