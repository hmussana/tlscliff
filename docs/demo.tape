# Terminal demo embedded at the top of README.
# Regenerate: vhs docs/demo.tape
# Important: agent shells often export NO_COLOR=1 — unset it or the GIF is plain.
Output assets/demo.gif
Require tlscliff
Set Shell "zsh"
Set FontSize 14
Set Width 1120
Set Height 720
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 8
Set MarginFill "#12141A"
Set Margin 16
Set Padding 12
Set PlaybackSpeed 1.05
Set TypingSpeed 26ms

Hide
Type "cd /Users/hassan.mussana/my-repos/tlscliff"
Enter
Type "export PATH=/Users/hassan.mussana/my-repos/tlscliff/.venv/bin:/opt/homebrew/bin:/usr/bin:/bin"
Enter
Type "unset NO_COLOR; export FORCE_COLOR=1; export TERM=xterm-256color; export COLORTERM=truecolor"
Enter
Type "clear"
Enter
Sleep 400ms
Show

Type "tlscliff aws scan --regions eu-central-1"
Enter
Sleep 2.4s

Type "tlscliff aws eval --inventory docs/demo-inventory.json"
Enter
Sleep 4.5s
