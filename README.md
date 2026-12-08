# scripts

Personal utility scripts for Gentoo Linux, KDE Plasma, and `ntfy` notifications.  
Scripts live in `~/src/github.com/MickCummins/scripts` and are symlinked into `~/.local/bin` so `git pull` updates every runnable command immediately.

## Included Scripts

| File | Command in `~/.local/bin` | Purpose |
| :--- | :--- | :--- |
| `setup-gentoo-git-ssh.sh` | `setup-gentoo-git-ssh` | Configures Git identity, Ed25519 SSH key, `systemd` `ssh-agent`, and KDE KWallet auto-unlock. |
| `init_home_layout.py` | `init-home-layout` | Standardises lowercase `$HOME` layout (`src`, `ai`, `docs`, `media`), XDG dirs, global `.gitignore`, `PATH`, and Dolphin Places. |
| `install.sh` | *(run in repo)* | Idempotently creates/updates all `~/.local/bin` symlinks and checks local prerequisites. |
| `portage_audit.py` | `portage-audit` | Audits Gentoo Portage configuration and packages. |
| `ntfy-send` | `ntfy-send` | Sends push notifications via `ntfy` using machine-local `~/.config/ntfy/env`. |
| `ntfy-run` | `ntfy-run` | Wraps a command and sends an `ntfy` alert on completion/failure. |
| `ntfy-watch-emerge` | `ntfy-watch-emerge` | Watches Portage `emerge` runs and notifies on finish. |

---

## Fresh Machine Setup

### 1. Set Up Git & GitHub SSH Access
Transfer `setup-gentoo-git-ssh.sh` to the new machine (or download it from GitHub) and run it:

```bash
chmod +x setup-gentoo-git-ssh.sh
./setup-gentoo-git-ssh.sh
```

* Add the generated `~/.ssh/id_ed25519.pub` key at **GitHub → Settings → SSH and GPG keys**.
* Log out and back into KDE Plasma so `ssh-agent.service` and KWallet unlock cleanly.
* Verify authentication before continuing:

```bash
ssh -T git@github.com
```

*(On non-Gentoo distributions, choose **Skip** at Step 1 when prompted to run `emerge`.)*

### 2. Clone This Repository
Cloning directly creates the parent `~/src/github.com/MickCummins/` directory automatically and pulls down all scripts in one step:

```bash
git clone git@github.com:MickCummins/scripts.git ~/src/[github.com/MickCummins/scripts](https://github.com/MickCummins/scripts)
```

### 3. Initialise the Home Directory Layout (Desktop / KDE Workstations)
Run the layout script to create the rest of the directory structure, XDG dirs, `~/.config/git/ignore`, systemd user `PATH`, and Dolphin Places:

```bash
python3 ~/src/[github.com/MickCummins/scripts/init_home_layout.py](https://github.com/MickCummins/scripts/init_home_layout.py)
```

*(Skip this step on headless servers where you only want the CLI scripts.)*

### 4. Link Commands into `~/.local/bin`
```bash
~/src/[github.com/MickCummins/scripts/install.sh](https://github.com/MickCummins/scripts/install.sh)
```

Verify all commands resolve cleanly:

```bash
ls -la ~/.local/bin
command -v init-home-layout portage-audit setup-gentoo-git-ssh ntfy-send ntfy-run ntfy-watch-emerge
```

### 5. Create Machine-Local Secrets (Not Tracked in Git)
`ntfy-send` reads its server and topic from `~/.config/ntfy/env` so private topics stay out of GitHub:

```bash
mkdir -p ~/.config/ntfy
cat <<'EOF' > ~/.config/ntfy/env
NTFY_URL="[https://ntfy.sh](https://ntfy.sh)"
NTFY_TOPIC="your-private-topic-here"
EOF
chmod 600 ~/.config/ntfy/env
```

---

## Day-to-Day Multi-Machine Sync

### Pull Latest Changes onto Any Machine
```bash
git -C ~/src/[github.com/MickCummins/scripts](https://github.com/MickCummins/scripts) pull
```
Because `~/.local/bin` uses symlinks, updated scripts take effect immediately. Only re-run `./install.sh` if a **new** script was added to the repository.

### Commit and Push Local Edits
```bash
cd ~/src/[github.com/MickCummins/scripts](https://github.com/MickCummins/scripts)
git status
git diff
git add -A
git commit -m "Describe what changed"
git push
```

### Adding a New Script
1. Save the script inside `~/src/github.com/MickCummins/scripts/`.
2. Add its `"filename:command-name"` entry to the `LINKS` array in `install.sh`.
3. Run `./install.sh` to create the symlink locally.
4. Commit and push both the new script and `install.sh`.
