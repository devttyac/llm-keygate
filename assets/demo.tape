# Reproducible Charmbracelet VHS demo script for llm-keygate
# Render after installing llm-keygate on macOS or Linux: vhs assets/demo.tape

Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 960
Set Height 540
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

# 1. Kernel DAC blocks interactive user and agent processes from reading stored keys
Type "cat /etc/llm-keygate/keys/canary.key"
Enter
Sleep 1500ms

# 2. Run all four security self-checks without exposing secrets
Type "/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/doctor.py --all"
Enter
Sleep 2500ms

# 3. Query keyless canary status endpoint without exposing route names or secrets
Type "curl -sS http://127.0.0.1:4195/v1/canary/status && echo"
Enter
Sleep 2500ms
