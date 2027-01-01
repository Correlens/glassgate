# Glasstap Demo 03 — Fail-closed File Vault headless approval TUI (`gtap vault watch`)
# Render with: vhs docs/demo/03-vault.tape
Output "docs/demo/03-vault.gif"

Set Shell "bash"
Set FontSize 15
Set Width 1060
Set Height 580
Set Padding 18
Set Theme "Catppuccin Mocha"
Set Framerate 24
Set TypingSpeed 40ms

Hide
Type `export PATH="$HOME/.local/bin:$PATH" PS1='$ '`
Enter
Type `DEMO=/tmp/gtap-demo-03; rm -rf $DEMO; mkdir -p $DEMO/run`
Enter
Type `python3 docs/demo/demo_helpers.py vault /tmp/gtap-demo-03/run/admin.sock >/dev/null 2>&1 & MOCK_PID=$!`
Enter
Sleep 600ms
Type `clear`
Enter
Sleep 400ms
Show

Type `# Live headless File Vault approval stream (deny suspicious agent read, grant 5m lease)`
Enter
Sleep 400ms
Type `gtap --no-banner vault watch --run-dir /tmp/gtap-demo-03/run`
Enter
Sleep 2500ms

Type `d`
Enter
Sleep 2500ms

Type `l`
Enter
Sleep 2500ms

Ctrl+C
Sleep 1s

Hide
Type `kill $MOCK_PID 2>/dev/null || true; rm -rf $DEMO`
Enter
Sleep 200ms
