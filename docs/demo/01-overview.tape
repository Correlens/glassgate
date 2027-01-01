# Glasstap Demo 01 — Start proxy, send an agent LLM request, inspect decoded flow
# Render with: vhs docs/demo/01-overview.tape
Output "docs/demo/01-overview.gif"

Set Shell "bash"
Set FontSize 15
Set Width 1060
Set Height 580
Set Padding 18
Set Theme "Catppuccin Mocha"
Set Framerate 24
Set TypingSpeed 35ms

Hide
Type `DEMO=/tmp/gtap-demo-01; rm -rf $DEMO; mkdir -p $DEMO/bin $DEMO/home $DEMO/cfg $DEMO/cache $DEMO/run`
Enter
Type `cp "$(command -v glasstap || echo $HOME/.local/bin/glasstap)" $DEMO/bin/glasstap && ln -sf $DEMO/bin/glasstap $DEMO/bin/gtap`
Enter
Type `export PATH="$DEMO/bin:$PATH" HOME=$DEMO/home XDG_CONFIG_HOME=$DEMO/home/.config XDG_CACHE_HOME=$DEMO/home/.cache XDG_RUNTIME_DIR=$DEMO/run DBUS_SESSION_BUS_ADDRESS= PS1='$ ' GLASSTAP_NO_CAP_PROBE=1`
Enter
Type `python3 docs/demo/demo_helpers.py http 19991 >/dev/null 2>&1 & MOCK_PID=$!`
Enter
Type `gtap() { command gtap --no-banner --config-dir $DEMO/cfg --cache-dir $DEMO/cache "$@"; }`
Enter
Type `clear`
Enter
Sleep 400ms
Show

Type `# 1. Start Glasstap proxy & Web Inspector`
Enter
Sleep 400ms
Type `gtap start -d --ui-port 18095 --http-port 18085 --socks-port 0 --transparent-port 0 --strict-ports`
Enter
Sleep 2s

Type `# 2. Route an AI coding-agent LLM request through the local proxy`
Enter
Sleep 300ms
Type `curl -sS --noproxy '' -x http://127.0.0.1:18085 http://127.0.0.1:19991/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"claude-sonnet-4","messages":[{"role":"user","content":"Audit outbound calls"}]}' | jq -c '{id, model, usage}'`
Enter
Sleep 2s

Type `# 3. Inspect captured flow + Tier-1 LLM dissection from local API`
Enter
Sleep 300ms
Type `TOK=$(gtap token show --raw); FID=$(curl -sS -H "Authorization: Bearer $TOK" http://127.0.0.1:18095/api/flows | jq -r '.flows[0].id'); curl -sS -H "Authorization: Bearer $TOK" "http://127.0.0.1:18095/api/flows/$FID" | jq '.flow | {process, method, path, verdict, dissector: .dissection.dissector, model: .dissection.fields.model, usage: .dissection.fields.usage}'`
Enter
Sleep 4s

Hide
Type `gtap stop >/dev/null 2>&1; kill $MOCK_PID 2>/dev/null || true; rm -rf $DEMO`
Enter
Sleep 300ms
