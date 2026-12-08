#!/usr/bin/env bash
# ==============================================================================
# Script Name:  setup-gentoo-git-ssh.sh
# Description:  Interactive installer and configurator for Git, OpenSSH, and
#               systemd/Wayland SSH + KWallet integration on Gentoo KDE Plasma
#               (using plasma-login-manager), linked to GitHub.
# Usage:        ./setup-gentoo-git-ssh.sh [--help]
#
# Why this script is structured this way:
#   - Uses `#!/usr/bin/env bash` so the kernel finds Bash via $PATH rather than
#     assuming a hardcoded path, keeping the script portable across setups.
#   - Runs as your normal user and elevates via sudo/doas ONLY for `emerge`,
#     preventing Git configs, SSH keys, and systemd user units from ending up
#     in /root or owned by root.
#   - Uses native systemd user units + environment.d for pure systemd/Wayland
#     instead of legacy X11/OpenRC shell wrappers.
#   - Follows the XDG Base Directory Specification for configs ($XDG_CONFIG_HOME)
#     and persistent logs ($XDG_STATE_HOME).
# ==============================================================================

# ------------------------------------------------------------------------------
# STRICT ERROR HANDLING
# Why it exists: By default, Bash ignores failed commands, expands typos in
# variable names to empty strings, and hides errors earlier in a `|` pipeline.
# How it helps:
#   -e          Exit immediately if any unchecked command returns non-zero.
#   -u          Fail loudly if an unset variable is referenced.
#   -o pipefail Fail a pipeline if ANY command in it fails, not just the last.
# ------------------------------------------------------------------------------
set -euo pipefail

# ------------------------------------------------------------------------------
# CONSTANTS (READONLY)
# Why they exist: Locking paths and package lists with `readonly` prevents
# accidental overwrites later in the script and creates a single place to edit.
# ------------------------------------------------------------------------------

# Strips directory prefixes from $0 so logs and help messages show a clean name
# regardless of whether you ran `./setup.sh` or `/home/user/bin/setup.sh`.
readonly APP_NAME="$(basename "$0")"

# Follows XDG Base Directory Specification for per-user configs and logs.
readonly CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
readonly LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/$APP_NAME"
readonly LOG_FILE="$LOG_DIR/run-$(date +%Y%m%d-%H%M%S).log"

# Standard OpenSSH paths inside the active user's home directory.
readonly SSH_DIR="$HOME/.ssh"
readonly SSH_KEY="$SSH_DIR/id_ed25519"
readonly SSH_PUB_KEY="${SSH_KEY}.pub"
readonly SSH_CONFIG="$SSH_DIR/config"

# Native systemd user & KDE Plasma Wayland configuration directories.
readonly SYSTEMD_USER_DIR="$CONFIG_DIR/systemd/user"
readonly ENV_D_DIR="$CONFIG_DIR/environment.d"
readonly PLASMA_DIR="$CONFIG_DIR/plasma-workspace"
readonly AUTOSTART_DIR="$CONFIG_DIR/autostart"

# Gentoo Portage atoms to install:
#   dev-vcs/git              Core Git version control system
#   net-misc/openssh         SSH client, ssh-keygen, ssh-agent, ssh-add
#   kde-plasma/ksshaskpass   KDE graphical passphrase prompt backed by KWallet
#   kde-plasma/kwallet-pam   PAM module to auto-unlock KWallet via plasma-login-manager
readonly GENTOO_PACKAGES=(
  "dev-vcs/git"
  "net-misc/openssh"
  "kde-plasma/ksshaskpass"
  "kde-plasma/kwallet-pam"
)

# ==============================================================================
# HELPER FUNCTIONS
# ==============================================================================

# Prints usage documentation. Keeping this in one function ensures `-h`,
# `--help`, and error messages always show identical instructions.
usage() {
  cat <<EOF
Usage: $APP_NAME [--help]

Interactive setup for Git, OpenSSH, systemd user ssh-agent + KWallet autostart,
and GitHub SSH authentication on Gentoo KDE Plasma (Wayland + plasma-login-manager).

Each step prompts "Proceed (Yes/Skip/No)" before making changes:
  - Type Yes  (or y) to execute the step.
  - Type Skip (or s) to skip the step and move to the next one.
  - Type No   (or n) to exit cleanly back to your shell.

Logs are saved to: $LOG_DIR
EOF
}

# Writes timestamped messages to the terminal and appends them to the XDG log
# file so you have an audit trail if a step fails or needs troubleshooting.
log() {
  local message="$1"
  local timestamp
  timestamp="$(date '+%Y-%m-%d %H:%M:%S')"
  printf '[%s] %s\n' "$timestamp" "$message" | tee -a "$LOG_FILE"
}

# Prints an error message to stderr (file descriptor 2) and exits with code 1.
# Centralizing fatal exits keeps error handling consistent.
die() {
  local message="$1"
  printf 'ERROR: %s\n' "$message" >&2
  if [[ -d "$LOG_DIR" ]]; then
    printf '[%s] ERROR: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$message" >> "$LOG_FILE"
  fi
  exit 1
}

# Detects whether the system uses `sudo` or `doas` (both are common on Gentoo).
# Why it exists: Allows privilege escalation strictly for `emerge` without
# requiring the user to execute the whole script as root.
detect_priv_cmd() {
  if command -v sudo >/dev/null 2>&1; then
    echo "sudo"
  elif command -v doas >/dev/null 2>&1; then
    echo "doas"
  else
    die "Neither 'sudo' nor 'doas' was found. Install one or emerge packages manually as root."
  fi
}

# Locates the ksshaskpass binary across standard Gentoo/Linux install paths.
# Why it exists: Avoids hardcoding a single path if a package installs it under
# /usr/libexec instead of /usr/bin.
find_ksshaskpass() {
  local bin_path
  bin_path="$(command -v ksshaskpass || true)"
  if [[ -n "$bin_path" ]]; then
    echo "$bin_path"
  elif [[ -x "/usr/libexec/ssh/ksshaskpass" ]]; then
    echo "/usr/libexec/ssh/ksshaskpass"
  else
    return 1
  fi
}

# Displays a clearly titled banner describing the upcoming step and enforces a
# valid "Proceed (Yes/Skip/No)" answer.
# Behaviour:
#   Yes  (y) -> returns 0 (execute step)
#   Skip (s) -> returns 1 (skip step; safe inside `if confirm_step ...; then`)
#   No   (n) -> logs exit and terminates the script cleanly (exit 0)
confirm_step() {
  local step_title="$1"
  local step_details="$2"
  local reply=""

  printf '\n==============================================================================\n'
  printf 'NEXT STEP: %s\n' "$step_title"
  printf -- '------------------------------------------------------------------------------\n'
  printf '%s\n' "$step_details"
  printf '==============================================================================\n'

  while true; do
    read -r -p "Proceed (Yes/Skip/No): " reply
    # Strip surrounding whitespace and convert to lowercase (Bash 4+) so inputs
    # like "YES", " skip ", or "n" are all handled cleanly.
    reply="${reply//[[:space:]]/}"
    reply="${reply,,}"

    case "$reply" in
      yes|y)
        log "Confirmed step: $step_title"
        return 0
        ;;
      skip|s)
        log "Skipped step: $step_title"
        return 1
        ;;
      no|n)
        log "Exited by user before step: $step_title (log file: $LOG_FILE)"
        exit 0
        ;;
      *)
        printf 'Invalid input. Please enter Yes, Skip, or No.\n'
        ;;
    esac
  done
}

# Prints the post-login verification instructions at the end of the script so
# you have the exact commands right in your terminal after setup completes.
print_post_login_verification() {
  cat <<'EOF'

==============================================================================
HOW TO VERIFY AFTER LOGGING BACK INTO KDE PLASMA (WAYLAND)
==============================================================================
1. Log out of KDE Plasma and sign back in via plasma-login-manager so systemd's
   environment.d variables and XDG autostart take effect.
   - On your first login, enter your SSH key passphrase in the ksshaskpass
     Wayland dialog and check "Remember password" to save it in KWallet.
   - For silent auto-unlock via kwallet-pam, ensure your default password-
     encrypted wallet ('kdewallet') uses the same password as your Linux login.

2. Open Konsole and verify the systemd user ssh-agent is active:
     systemctl --user status ssh-agent.service

3. Verify your Wayland session environment variables are set:
     echo "$SSH_AUTH_SOCK"
     echo "$SSH_ASKPASS"
     echo "$SSH_ASKPASS_REQUIRE"
   Expected:
     /run/user/<uid>/ssh-agent.socket
     /usr/bin/ksshaskpass
     prefer

4. Confirm your Ed25519 key is already loaded in ssh-agent (no passphrase prompt):
     ssh-add -l

5. Re-test GitHub SSH authentication without typing a passphrase:
     ssh -T git@github.com
==============================================================================
EOF
}

# ==============================================================================
# SETUP STEPS
# ==============================================================================

# Step 1: Install required Gentoo packages via Portage.
# Uses `--ask` so you can review USE flags/dependencies before compiling, and
# `--noreplace` so Portage skips packages already installed in @world instead
# of needlessly recompiling them.
step_install_packages() {
  local priv_cmd
  priv_cmd="$(detect_priv_cmd)"

  log "Running Portage via $priv_cmd for: ${GENTOO_PACKAGES[*]}"
  # Run directly on the TTY (not piped to tee) so Portage's interactive prompt
  # and progress output work normally.
  "$priv_cmd" emerge --ask --noreplace "${GENTOO_PACKAGES[@]}"
  log "Package installation step finished."
}

# Step 2: Configure your global Git identity and default branch.
# Why it exists: GitHub links commits to your profile via `user.email`, and
# setting `init.defaultBranch main` matches GitHub's modern default branch name.
step_configure_git() {
  if ! command -v git >/dev/null 2>&1; then
    die "Git is not installed. Run Step 1 first or install dev-vcs/git."
  fi

  # `|| true` prevents `set -e` from exiting if these keys are not set yet.
  local current_name current_email input_name input_email
  current_name="$(git config --global --get user.name || true)"
  current_email="$(git config --global --get user.email || true)"

  read -r -p "Git user.name [${current_name:-Your Name}]: " input_name
  read -r -p "GitHub user.email [${current_email:-you@example.com}]: " input_email

  # Keep existing values if the user simply hits Enter.
  input_name="${input_name:-$current_name}"
  input_email="${input_email:-$current_email}"

  if [[ -z "$input_name" || -z "$input_email" ]]; then
    die "Both Git user.name and user.email are required."
  fi

  git config --global user.name "$input_name"
  git config --global user.email "$input_email"
  git config --global init.defaultBranch main

  log "Configured Git identity: $input_name <$input_email> (default branch: main)."
}

# Step 3: Generate an Ed25519 SSH key pair for GitHub.
# Why Ed25519: Shorter, faster, and more secure than legacy RSA keys.
# Safety check: Never silently overwrites an existing key pair.
step_generate_ssh_key() {
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    die "ssh-keygen is not installed. Run Step 1 first or install net-misc/openssh."
  fi

  # OpenSSH refuses to use keys if ~/.ssh is accessible by group or others.
  mkdir -p -m 700 "$SSH_DIR"

  if [[ -f "$SSH_KEY" ]]; then
    log "Existing SSH key found at $SSH_KEY. Leaving it untouched to avoid overwriting."
    return 0
  fi

  # Pull email from Git config for the key comment; fall back to user@host if
  # Step 2 was skipped. Uses $HOSTNAME/uname so net-tools isn't required.
  local key_comment
  key_comment="$(git config --global --get user.email || true)"
  if [[ -z "$key_comment" ]]; then
    key_comment="${USER}@${HOSTNAME:-$(uname -n)}"
  fi

  printf 'You will now be prompted for a passphrase (recommended; KWallet can cache it).\n'
  ssh-keygen -t ed25519 -C "$key_comment" -f "$SSH_KEY"
  log "Generated new Ed25519 SSH key at $SSH_KEY."
}

# Step 4: Configure ~/.ssh/config for GitHub and print the public key.
# Why it exists: Setting `AddKeysToAgent yes` tells SSH to automatically load
# your key into your running systemd ssh-agent on first use.
step_configure_ssh_and_show_key() {
  if [[ ! -f "$SSH_PUB_KEY" ]]; then
    die "Public key not found at $SSH_PUB_KEY. Run Step 3 first."
  fi

  mkdir -p -m 700 "$SSH_DIR"

  # Only append a GitHub host block if one is not already configured.
  if [[ -f "$SSH_CONFIG" ]] && grep -Eq '^[[:space:]]*Host[[:space:]]+github\.com([[:space:]]|$)' "$SSH_CONFIG"; then
    log "A 'Host github.com' entry already exists in $SSH_CONFIG; leaving it unchanged."
  else
    cat <<EOF >> "$SSH_CONFIG"

# Added by $APP_NAME for GitHub SSH authentication
Host github.com
  HostName github.com
  User git
  IdentityFile $SSH_KEY
  AddKeysToAgent yes
EOF
    chmod 600 "$SSH_CONFIG"
    log "Added 'Host github.com' block to $SSH_CONFIG (permissions set to 600)."
  fi

  printf '\n--- COPY THIS PUBLIC KEY TO GITHUB ---\n'
  cat "$SSH_PUB_KEY"
  printf -- '--------------------------------------\n'
  printf 'In GitHub, go to: Settings -> SSH and GPG keys -> New SSH key\n'
  printf 'Paste the single line above, save it, then return here.\n'
  read -r -p "Press Enter once you have added the key to GitHub..."
}

# Step 5: Configure pure systemd user ssh-agent + environment.d + KDE Wayland autostart.
# Why this design fits pure systemd + Wayland + plasma-login-manager:
#   - ssh-agent runs as a proper systemd user unit bound to %t/ssh-agent.socket
#     ($XDG_RUNTIME_DIR/ssh-agent.socket, mode 0700 tmpfs).
#   - ~/.config/environment.d/10-ssh-agent.conf exports SSH_AUTH_SOCK and
#     SSH_ASKPASS into the systemd user manager so EVERY Wayland app, Plasma
#     component, and Konsole tab sees them automatically.
#   - An XDG autostart .desktop entry (converted by systemd's xdg-autostart
#     generator inside Plasma) runs ssh-add after Wayland is up, so ksshaskpass
#     can show its graphical prompt on first login and save the passphrase in KWallet.
step_configure_systemd_kde_ssh() {
  local ksshaskpass_bin ssh_agent_bin rm_bin
  ksshaskpass_bin="$(find_ksshaskpass || true)"
  ssh_agent_bin="$(command -v ssh-agent || true)"
  rm_bin="$(command -v rm || true)"

  if [[ -z "$ksshaskpass_bin" ]]; then
    die "ksshaskpass was not found. Run Step 1 first or install kde-plasma/ksshaskpass."
  fi
  if [[ -z "$ssh_agent_bin" ]] || ! command -v ssh-add >/dev/null 2>&1; then
    die "OpenSSH agent tools (ssh-agent/ssh-add) not found. Install net-misc/openssh."
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    die "systemctl was not found. This step requires a systemd environment."
  fi

  mkdir -p "$SYSTEMD_USER_DIR" "$ENV_D_DIR" "$PLASMA_DIR" "$AUTOSTART_DIR"

  local unit_file="$SYSTEMD_USER_DIR/ssh-agent.service"
  local env_file="$ENV_D_DIR/10-ssh-agent.conf"
  local loader_script="$PLASMA_DIR/ssh-add-kwallet.sh"
  local autostart_desktop="$AUTOSTART_DIR/ssh-add-kwallet.desktop"

  # 1) systemd user unit for ssh-agent.
  # %t resolves to $XDG_RUNTIME_DIR (/run/user/<uid>).
  # ExecStartPre cleans up any stale socket; SuccessExitStatus=2 treats
  # ssh-agent's normal SIGTERM exit code as a clean shutdown.
  cat <<EOF > "$unit_file"
[Unit]
Description=OpenSSH private key agent
Documentation=man:ssh-agent(1)

[Service]
Type=simple
Environment=SSH_AUTH_SOCK=%t/ssh-agent.socket
ExecStartPre=-${rm_bin} -f %t/ssh-agent.socket
ExecStart=${ssh_agent_bin} -D -a %t/ssh-agent.socket
SuccessExitStatus=2

[Install]
WantedBy=default.target
EOF
  chmod 644 "$unit_file"
  log "Wrote systemd user unit: $unit_file"

  # 2) systemd environment.d config so Wayland Plasma and all child terminals
  # receive SSH_AUTH_SOCK and ksshaskpass settings automatically on login.
  cat <<EOF > "$env_file"
# Managed by $APP_NAME
# Read by systemd's environment.d generator for KDE Plasma Wayland sessions.
SSH_AUTH_SOCK=\${XDG_RUNTIME_DIR}/ssh-agent.socket
SSH_ASKPASS=${ksshaskpass_bin}
SSH_ASKPASS_REQUIRE=prefer
EOF
  chmod 644 "$env_file"
  log "Wrote systemd environment.d config: $env_file"

  # 3) Reload systemd user manager and enable + start ssh-agent.service now.
  systemctl --user daemon-reload
  systemctl --user enable --now ssh-agent.service
  log "Enabled and started systemd user unit: ssh-agent.service"

  # Export socket into this script's current process so Step 6 can use the new
  # agent immediately without waiting for a logout/login cycle.
  if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
    export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/ssh-agent.socket"
    export SSH_ASKPASS="$ksshaskpass_bin"
    export SSH_ASKPASS_REQUIRE="prefer"
  fi

  # 4) Key loader helper: idempotently loads your Ed25519 key into ssh-agent
  # via ksshaskpass/KWallet (skips re-adding if the key is already loaded).
  cat <<EOF > "$loader_script"
#!/bin/sh
# Managed by $APP_NAME
# Preloads your SSH key into systemd's ssh-agent via ksshaskpass and KWallet.

export SSH_AUTH_SOCK="\${SSH_AUTH_SOCK:-\${XDG_RUNTIME_DIR}/ssh-agent.socket}"
export SSH_ASKPASS="${ksshaskpass_bin}"
export SSH_ASKPASS_REQUIRE="prefer"

if [ -f "${SSH_KEY}" ] && [ -f "${SSH_PUB_KEY}" ]; then
  pub_key="\$(awk '{print \$1 " " \$2}' "${SSH_PUB_KEY}")"
  if ! ssh-add -L 2>/dev/null | grep -Fq "\$pub_key"; then
    exec ssh-add -q "${SSH_KEY}" </dev/null
  fi
fi
EOF
  chmod 700 "$loader_script"
  log "Wrote KDE key loader helper: $loader_script"

  # 5) XDG Autostart entry: launched by Plasma's Wayland systemd startup target
  # once WAYLAND_DISPLAY and KWallet are ready.
  cat <<EOF > "$autostart_desktop"
[Desktop Entry]
Type=Application
Name=SSH Add (KWallet)
Comment=Preload SSH key into systemd ssh-agent using ksshaskpass and KWallet
Exec="${loader_script}"
TryExec=${ksshaskpass_bin}
OnlyShowIn=KDE;
Terminal=false
NoDisplay=true
StartupNotify=false
EOF
  chmod 644 "$autostart_desktop"
  log "Wrote KDE Wayland autostart entry: $autostart_desktop"
}

# Step 6: Verify SSH connectivity and authentication with GitHub.
# Why we capture the exit code manually: GitHub intentionally returns exit code
# 1 even when authentication SUCCEEDS (because shell access is disabled). Without
# `|| rc=$?`, `set -e` would mistakenly treat a successful test as a crash.
step_test_github_ssh() {
  if ! command -v ssh >/dev/null 2>&1; then
    die "ssh client is not installed."
  fi

  log "Testing SSH connection to git@github.com..."
  printf 'If this is your first connection, verify GitHub'\''s host fingerprint and type yes.\n\n'

  local rc=0
  ssh -T git@github.com || rc=$?

  if [[ "$rc" -eq 1 || "$rc" -eq 0 ]]; then
    log "GitHub SSH test completed (exit code $rc). If you saw 'successfully authenticated', you are ready."
  else
    log "GitHub SSH test failed with exit code $rc. Check that the public key was added to GitHub."
    return 1
  fi
}

# ==============================================================================
# MAIN ENTRY POINT
# ==============================================================================

# Wrapping execution in main() keeps top-level scope clean, lets helpers be
# defined above in a readable order, and makes the script's start point obvious.
main() {
  # Guard against running the whole script with sudo/root.
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    die "Do not run this script as root. Run it as your regular user; it will call sudo/doas only for emerge."
  fi

  # Create the XDG state log directory with owner-only permissions (0700)
  # before any log() calls run.
  mkdir -p -m 700 "$LOG_DIR"
  log "Starting $APP_NAME (log file: $LOG_FILE)"

  if confirm_step \
    "1/6 - Install Git, OpenSSH, ksshaskpass, and kwallet-pam via Portage" \
    "Runs 'emerge --ask --noreplace ${GENTOO_PACKAGES[*]}' using sudo/doas."; then
    step_install_packages
  fi

  if confirm_step \
    "2/6 - Configure Global Git Identity" \
    "Sets your global Git user.name, user.email, and default branch ('main')."; then
    step_configure_git
  fi

  if confirm_step \
    "3/6 - Generate Ed25519 SSH Key Pair" \
    "Creates $SSH_KEY and $SSH_PUB_KEY (skips safely if a key already exists)."; then
    step_generate_ssh_key
  fi

  if confirm_step \
    "4/6 - Update ~/.ssh/config and Display Public Key for GitHub" \
    "Adds a 'Host github.com' entry to $SSH_CONFIG and prints your public key to paste into GitHub."; then
    step_configure_ssh_and_show_key
  fi

  if confirm_step \
    "5/6 - Configure systemd ssh-agent, environment.d, and KDE Wayland KWallet Autostart" \
    "Creates and enables ssh-agent.service, writes $ENV_D_DIR/10-ssh-agent.conf, and adds a KDE Wayland autostart entry for ksshaskpass/KWallet."; then
    step_configure_systemd_kde_ssh
  fi

  if confirm_step \
    "6/6 - Test SSH Connection to GitHub" \
    "Runs 'ssh -T git@github.com' to verify authentication with your GitHub account."; then
    step_test_github_ssh
  fi

  log "All steps processed. Full log saved to: $LOG_FILE"
  print_post_login_verification
}

# ------------------------------------------------------------------------------
# ARGUMENT CHECK & EXECUTION
# Why `${1:-}` is used: Under `set -u`, checking bare `$1` with zero arguments
# crashes with "unbound variable". Defaulting to empty prevents that error, and
# `exit 0` ensures `--help` exits cleanly without running main().
# ------------------------------------------------------------------------------
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

# Forwarding `"$@"` preserves every command-line argument intact, including
# spaces, if you later extend main() to accept flags or options.
main "$@"