# Sourced by zsh in agent sessions. No child process is started.
() {
  emulate -L zsh
  local sock="$HOME/.local/state/kktun-bar/control.sock"
  [[ -S "$sock" && -O "$sock" ]] || return 0
  local thread="${T3CODE_THREAD_ID:-}" codex="${CODEX_THREAD_ID:-}"
  local agy="${ANTIGRAVITY_CONVERSATION_ID:-${ANTIGRAVITY_ROOT_CONVERSATION_ID:-}}"
  local claude="${CLAUDE_CODE_SESSION_ID:-}"
  local v REPLY fd
  [[ -n "$thread$codex$agy$claude" ]] || return 0
  for v in "$thread" "$codex" "$agy" "$claude"; do
    [[ "$v" != *[^a-zA-Z0-9._:%-]* && ${#v} -le 512 ]] || return 0
  done
  zmodload zsh/net/socket zsh/system zsh/zselect || return 0
  zsocket "$sock" || return 0
  fd="$REPLY"
  {
    # Keep the peer alive until LOCAL_PEERPID is read, with a 30 ms ceiling.
    syswrite -o "$fd" '{"version":1,"args":["t3.attach","'"$thread"'","'"$codex"'","'"$agy"'","'"$claude"'"]}'$'\n' &&
      zselect -t 3 -r "$fd"
  } always {
    exec {fd}>&-
  }
} 2>/dev/null || true
