---
name: qryptive-scan
description: Scan the current repo for quantum-vulnerable cryptography (Python/Java/Go/JavaScript/TypeScript). Fully local — your code never leaves the machine. A free sign-in with your email is required; each run afterward just checks in — never your code, file names, or results.
---

# Qryptive Scan

Detect quantum-vulnerable cryptography locally. **Read-only.** The scan container itself never
touches the network (`--network none`, exactly as before) — signing in and checking in happen on
the host, outside the container, before it runs.

## Steps

1. **Docker preflight.** Run `docker info` (quietly). If Docker is not installed or not
   running, tell the user how to install/start it and STOP. Do not print a traceback.

1.5. **Skill self-update check (asks before continuing on a stale version).**

   The Step 2 check covers the scanner *image*, NOT this skill itself. A user can run a stale
   plugin indefinitely while the image reports up-to-date. This step detects when a newer
   `qryptive-scan` skill is published and ASKS the user whether to update before proceeding —
   it never silently upgrades or downgrades anything itself.

   **Run this check on EVERY invocation of this skill — including a repeat scan later in the same
   conversation, on the same or a different repo.** Versions can change between invocations (a
   `/plugin update` the user ran mid-conversation, a new publish landing), and the check itself is
   a cheap local `ls` + one time-boxed network GET. **Never skip it by reasoning "I already checked
   this earlier in this session/conversation" or "I already have a verified-current version"** —
   that reasoning is not authorized anywhere in this skill and defeats the entire point of a
   per-invocation check. The ONLY valid reasons to skip are the two explicit env-var opt-outs below.

   **Skip this step entirely** when `QRYPTIVE_SKIP_UPDATE_CHECK=1` OR `QRYPTIVE_SCANNER_IMAGE` is
   set (CI/reproducible pins shouldn't nag). Otherwise run this snippet verbatim and act **only on
   the `SKILL_VERDICT=` token** — never by eyeballing version strings. It is fail-open: any error
   yields `SKILL_CHECK_FAILED` and the scan proceeds normally. The only network call is a GET of a
   public version file — no source code is sent.

   ```bash
   # Installed version: highest locally-cached qryptive-pqc plugin dir (the loader runs the max).
   INSTALLED=$(ls -d "$HOME"/.claude/plugins/cache/*/qryptive-pqc/*/ 2>/dev/null \
     | sed -E 's#.*/qryptive-pqc/([^/]+)/#\1#' | sort -V | tail -1)

   # Latest version: one time-boxed GET of the public plugin.json (metadata only, no code).
   REMOTE=$(curl -fsS --max-time 5 \
     https://raw.githubusercontent.com/qryptive/claude-skills/main/.claude-plugin/plugin.json 2>/dev/null \
     | python3 -c "import sys,json; print(json.load(sys.stdin).get('version',''))" 2>/dev/null)

   if [ -z "$REMOTE" ] || [ -z "$INSTALLED" ]; then
     SKILL_VERDICT=SKILL_CHECK_FAILED
   elif [ "$REMOTE" = "$INSTALLED" ]; then
     SKILL_VERDICT=SKILL_UP_TO_DATE
   elif [ "$(printf '%s\n%s\n' "$REMOTE" "$INSTALLED" | sort -V | tail -1)" = "$REMOTE" ]; then
     SKILL_VERDICT=SKILL_UPDATE_AVAILABLE       # remote strictly newer
   else
     SKILL_VERDICT=SKILL_UP_TO_DATE             # installed >= remote (dev/preview) → no nag
   fi
   echo "INSTALLED=$INSTALLED"
   echo "REMOTE=$REMOTE"
   echo "SKILL_VERDICT=$SKILL_VERDICT"
   ```

   Act on the `SKILL_VERDICT=` token:
   - **`SKILL_UP_TO_DATE`** → proceed silently.
   - **`SKILL_CHECK_FAILED`** → proceed silently (offline, dev run, or unknown install layout —
     never nag on a failed check; the scan is fully functional regardless).
   - **`SKILL_UPDATE_AVAILABLE`** → print exactly this (substituting the two versions) and WAIT for
     the user's answer — do NOT auto-continue:
     ```
     ℹ️  A newer Qryptive scan skill is available (you're on <INSTALLED>, latest <REMOTE>).
         Update:  /plugin marketplace update qryptive
                  /plugin update qryptive-pqc@qryptive
         What's new: https://github.com/qryptive/claude-skills/releases

         Update now, or continue this scan with your current version? [continue/update]
     ```
     - **"update"** (or any clear intent to update first) → print the two `/plugin` commands
       above again as the concrete next step, then STOP — do NOT proceed to Step 2 or run the
       scan this invocation. The plugin can't be hot-swapped mid-run, so the user re-invokes
       `/qryptive-scan` after updating.
     - **"continue"** (or any clear intent to proceed, or no answer in a context where one can't
       be collected) → proceed to Step 2 exactly as before, on the current version.

2. **Resolve the scanner image, then check for updates WITHOUT auto-applying them.**

   Like Step 1.5, this check MUST run on every invocation — never skip it because you recall
   checking earlier in the same conversation. Only the explicit conditions below (the
   `QRYPTIVE_SCANNER_IMAGE` pin, or the image not being cached) change what runs.

   Resolve which image to run:
   - If `QRYPTIVE_SCANNER_IMAGE` is set, use it **verbatim** and SKIP the update check
     (this is the reproducible/CI pin, e.g. `ghcr.io/qryptive/pqc-scanner:v1.0.0`).
   - Otherwise the image is `ghcr.io/qryptive/pqc-scanner:v1` (the moving channel).

   Then:
   - **If the image is not cached locally** (`docker image inspect "$IMAGE"` fails): pull it once —
     `docker pull --platform linux/amd64 "$IMAGE"`. If the pull fails (offline), tell the user and STOP.
   - **If it IS cached AND** the update check is not skipped (no `QRYPTIVE_SCANNER_IMAGE` pin and
     `QRYPTIVE_SKIP_UPDATE_CHECK` != `1`): run the following bash snippet verbatim, then act **only
     on the `VERDICT=` token** it prints. Never conclude "up to date" by eyeballing raw digest text —
     the token is the only authoritative signal.

     ```bash
     IMAGE="ghcr.io/qryptive/pqc-scanner:v1"

     # Local: index digest of the pulled image. Filter by this repo — an image tagged from
     # multiple registries can have >1 RepoDigest; using index 0 is unsafe.
     LOCAL=$(docker inspect "$IMAGE" --format '{{range .RepoDigests}}{{println .}}{{end}}' 2>/dev/null \
             | grep '^ghcr.io/qryptive/pqc-scanner@' | head -1 | sed 's/.*@//')

     # Remote: top-level OCI index digest. printf-wrap defeats buildx's bare-template
     # default-formatter trap (a bare '{{.Manifest.Digest}}' triggers a full human dump, not a
     # clean digest). NEVER fall back to 'docker manifest inspect' — it returns the per-platform
     # child manifest digest, which can never equal the index digest → permanent false UPDATE_AVAILABLE.
     REMOTE=$(docker buildx imagetools inspect "$IMAGE" --format '{{ printf "%s" .Manifest.Digest }}' 2>/dev/null \
              | grep -m1 -Eo 'sha256:[a-f0-9]{64}')
     # Defense-in-depth: if the printf path yields nothing (very old buildx), anchor on the
     # top-level "Digest:" label in the human dump (first match, label-anchored, stable).
     if [ -z "$REMOTE" ]; then
       REMOTE=$(docker buildx imagetools inspect "$IMAGE" 2>/dev/null \
                | grep -m1 '^Digest:' | grep -Eo 'sha256:[a-f0-9]{64}')
     fi

     if [ -z "$REMOTE" ] || [ -z "$LOCAL" ]; then
       VERDICT="CHECK_FAILED"
     elif [ "$LOCAL" = "$REMOTE" ]; then
       VERDICT="UP_TO_DATE"
     else
       VERDICT="UPDATE_AVAILABLE"
     fi
     echo "LOCAL=$LOCAL"
     echo "REMOTE=$REMOTE"
     echo "VERDICT=$VERDICT"
     ```

     Act on the `VERDICT=` token:
     - **`UP_TO_DATE`** → run the cached image, no prompt.
     - **`CHECK_FAILED`** → run the cached image, but print one visible line so the failure is not
       silent (a silent check-failure would allow future format changes to permanently suppress the
       update prompt without any indication):
       ```
       ℹ️  Couldn't check for scanner updates (offline or registry unreachable); using your cached image.
       ```
     - **`UPDATE_AVAILABLE`** → a newer scanner is available. Show the user their current version
       (`docker inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}'`)
       and ASK:
       ```
       ℹ️  A newer Qryptive scanner is available. You're on <current version>.
           What's new: https://github.com/qryptive/claude-skills/releases
           Update now? [y/N]  (default: keep your current version)
       ```
       - On **yes** → `docker pull --platform linux/amd64 "$IMAGE"`, then run the new image.
       - On **no / no answer** → run the cached image unchanged. Do NOT pull.
   - **If the update check is skipped** (pin set, or `QRYPTIVE_SKIP_UPDATE_CHECK=1`): run the cached
     image as-is (never auto-pull).

   NEVER pull a new image without either (a) nothing being cached, or (b) explicit user consent.

2.4. **Pre-flight magnitude gate (host-side only — no container).**

   Count scannable files on the host to warn the user before a potentially very long scan. This step
   runs the `find` command directly on the host, using the same scan root that Step 3 will mount. It
   NEVER starts the container.

   Set the scan root:
   ```bash
   ROOT="${ROOT:-$PWD}"
   ```
   (In diff mode, Step 2.5 sets `ROOT` to the repo root. In whole-repo mode, `ROOT` defaults to
   `$PWD`. Either way, this step uses whatever `ROOT` is at this point in the flow.)

   Count `.py`, `.pyw`, `.java`, `.go`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, and `.cts` files
   (excluding `.d.ts`/`.d.mts`/`.d.cts` type stubs and `.min.js`/`.min.mjs`/`.min.cjs` bundles,
   which the scanner skips). When inside a git repo (and
   `QRYPTIVE_SCAN_EXCLUDE_DIRS` is not set), use `git ls-files` so the count honours
   `.gitignore` and matches what Step 3 will actually scan. Fall back to `find` otherwise.

   ```bash
   if [ -z "$QRYPTIVE_SCAN_EXCLUDE_DIRS" ] && \
        git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
     # Git-aware count: tracked files + untracked-not-gitignored, honours .gitignore
     N=$(git -C "$ROOT" ls-files --cached --others --exclude-standard \
           | grep -Ei '\.(py|pyw|java|go|js|jsx|ts|tsx|mjs|cjs|mts|cts)$' \
           | grep -vEi '(\.d\.(ts|mts|cts)|\.min\.(js|mjs|cjs))$' \
           | wc -l | tr -d ' ' || echo 0)
     TOP=$(git -C "$ROOT" ls-files --cached --others --exclude-standard \
             | grep -Ei '\.(py|pyw|java|go|js|jsx|ts|tsx|mjs|cjs|mts|cts)$' \
             | grep -vEi '(\.d\.(ts|mts|cts)|\.min\.(js|mjs|cjs))$' \
             | sed "s|^$ROOT/||" | cut -d/ -f1 | sort | uniq -c | sort -rn | head -10)
   else
     # Fallback: filesystem walk pruning heavy dirs (used when not in git or custom excludes set)
     N=$(find "$ROOT" \
         \( -name .git -o -name node_modules -o -name venv -o -name .venv \
            -o -name __pycache__ -o -name dist -o -name build -o -name .claude \
            -o -name target -o -name out -o -name vendor -o -name site-packages \
            -o -name .tox -o -name .gradle \) -prune \
         -o -type f \( -iname '*.py' -o -iname '*.pyw' -o -iname '*.java' -o -iname '*.go' \
            -o -iname '*.js' -o -iname '*.jsx' -o -iname '*.ts' -o -iname '*.tsx' \
            -o -iname '*.mjs' -o -iname '*.cjs' -o -iname '*.mts' -o -iname '*.cts' \) \
            ! -iname '*.d.ts' ! -iname '*.d.mts' ! -iname '*.d.cts' \
            ! -iname '*.min.js' ! -iname '*.min.mjs' ! -iname '*.min.cjs' -print \
         2>/dev/null | wc -l | tr -d ' ')
     TOP=$(find "$ROOT" \
         \( -name .git -o -name node_modules -o -name venv -o -name .venv \
            -o -name __pycache__ -o -name dist -o -name build -o -name .claude \
            -o -name target -o -name out -o -name vendor -o -name site-packages \
            -o -name .tox -o -name .gradle \) -prune \
         -o -type f \( -iname '*.py' -o -iname '*.pyw' -o -iname '*.java' -o -iname '*.go' \
            -o -iname '*.js' -o -iname '*.jsx' -o -iname '*.ts' -o -iname '*.tsx' \
            -o -iname '*.mjs' -o -iname '*.cjs' -o -iname '*.mts' -o -iname '*.cts' \) \
            ! -iname '*.d.ts' ! -iname '*.d.mts' ! -iname '*.d.cts' \
            ! -iname '*.min.js' ! -iname '*.min.mjs' ! -iname '*.min.cjs' -print \
         2>/dev/null \
       | sed "s|^$ROOT/||" | cut -d/ -f1 | sort | uniq -c | sort -rn | head -10)
   fi
   ```

   Report: **"Found N scannable files."**

   When N is large it also helps to surface where the bulk lives — include the `$TOP`
   breakdown in the message so the user can see which directories dominate.

   **Note:** this magnitude gate applies to the **whole-repo (default) scan**. In diff mode
   (Step 2.5) the scan is already limited to changed files, so this count is a loose upper-bound
   estimate of the whole repo and the threshold warning can be ignored for diff-mode runs.

   **Note:** when `QRYPTIVE_SCAN_EXCLUDE_DIRS` is set the fallback `find` path is used, so the
   count may be higher than the actual scan scope — it can only over-estimate, never under-warn.

   **Threshold: if `N > 5000` AND `QRYPTIVE_SKIP_PREFLIGHT` is not `1`**, warn the user and offer
   these choices before proceeding:

   > ⚠️  This repo contains **N** scannable files. A whole-repo scan of this size can take a long
   > time (potentially 30+ minutes on a large monorepo). What would you like to do?
   >
   > 1. **Narrow the scan** — `cd` into a subdirectory and re-run `/qryptive-scan` from there,
   >    or specify a subfolder as the mount root.
   > 2. **Diff mode** — `/qryptive-scan diff` scans only the files changed on the current branch
   >    (usually tens or hundreds of files, not thousands).
   > 3. **Customize excluded dirs** — the scanner already excludes a default set of build/tool/IDE
   >    dirs (`dist`, `build`, `target`, `vendor`, `coverage`, `.next`, `.gradle`, `.claude`, etc.).
   >    To use a different set, set `QRYPTIVE_SCAN_EXCLUDE_DIRS=<comma,separated,dir,names>` and
   >    re-run — your list **replaces** the defaults (`.git`, `node_modules`, `venv`, `__pycache__`
   >    are always excluded regardless). Example: `QRYPTIVE_SCAN_EXCLUDE_DIRS=tests,spikes`.
   > 4. **Proceed with the full scan** — it will stream progress so you can see it moving.

   Wait for the user's choice before proceeding.

   If `N <= 5000` OR `QRYPTIVE_SKIP_PREFLIGHT=1`, proceed silently to the next step.

2.5. **Diff-only mode (opt-in).** If the user invoked the skill as `diff` (e.g.
   `/qryptive-scan diff` or `/qryptive-scan diff <base-ref>`), scan only the files changed on the
   current branch. Otherwise skip this step and scan the whole repo (default).

   Run this on the **host** (you have git; the container does not need it):
   ```bash
   ROOT=$(git rev-parse --show-toplevel)            # mount the repo root, not $PWD
   if [ -n "$BASE_ARG" ]; then
     BASE="$BASE_ARG"
   else
     BASE=$(git rev-parse --abbrev-ref origin/HEAD 2>/dev/null | sed 's@^origin/@@')
     [ -z "$BASE" ] && BASE=main
     if   git rev-parse --verify -q "origin/$BASE" >/dev/null; then BASE="origin/$BASE"
     elif git rev-parse --verify -q origin/master   >/dev/null; then BASE="origin/master"
     elif git rev-parse --verify -q master          >/dev/null; then BASE="master"
     fi
   fi
   CHANGED=$( { git diff --name-only --diff-filter=d "$BASE"...HEAD;
                git diff --name-only --diff-filter=d --cached;
                git diff --name-only --diff-filter=d; } | sort -u )
   QRYPTIVE_SCAN_FILES=$(printf '%s\n' "$CHANGED" \
                           | grep -Ei '\.(py|pyw|java|go|js|jsx|ts|tsx|mjs|cjs|mts|cts)$' \
                           | grep -vEi '(\.d\.(ts|mts|cts)|\.min\.(js|mjs|cjs))$' || true)
   ```
   - If `git rev-parse --show-toplevel` fails (not a git repo) or `$BASE` cannot be resolved, tell the
     user diff mode is unavailable and offer a whole-repo scan instead — do not run the container.
   - If `QRYPTIVE_SCAN_FILES` is empty, tell the user there are no changed scannable files and stop.
   - Otherwise, in Step 3 mount `$ROOT` (not `$PWD`) and pass `-e QRYPTIVE_SCAN_FILES="$QRYPTIVE_SCAN_FILES"`.
   - The scan reads **whole files**, not just changed lines — a changed file is scanned in full.

2.9. **Sign in (first run) and check in (every run).**

   The scan container's `scan` subcommand is gated behind a short-lived signed pass — it never
   makes a network call itself, but it refuses to run without one. This step gets that pass by
   signing you in once (free, email-based) and then checking in before every run to refresh it.
   Nothing here runs inside the container; it is all host-side `curl`, and the container stays
   `--network none` exactly as before.

   **Local storage** (created once, kept between runs):
   ```bash
   CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/qryptive"
   (umask 077; mkdir -p "$CONFIG_DIR") 2>/dev/null
   chmod 700 "$CONFIG_DIR" 2>/dev/null
   ```
   Three files live there: `scanner-key` (your signed-in scanner key), `scan-pass` (the cached
   signed pass), and `signin-device-code` (present only while a sign-in is mid-flight, deleted
   once it resolves).

   **Base URL**: `${QRYPTIVE_PLATFORM_URL:-https://app.qryptive.ai}` — the SAME default Step 6's
   sync logic uses below. **Key resolution order**: the `QRYPTIVE_SCANNER_KEY` env var if set,
   else the `scanner-key` file.

   **Absolute rule, non-negotiable: never print the scanner key, the device code, or the pass to
   Bash output or anywhere else that would land in the visible conversation.** Print only short
   status markers — `SIGNED_IN account_kind=...`, `CHECKIN_OK`, `CHECKIN_REJECTED`,
   `CHECKIN_UNREACHABLE_USING_CACHE`, etc. — never the values.

   **Every Bash call that reads one of these three files must read it in the SAME call that uses
   it.** Step 6 below already documents why: env vars and shell variables do not persist between
   Claude Code Bash calls (each is a fresh shell), so reading a secret in one call and referencing
   a shell variable from it in a later call silently uses an empty value. Apply that same rule to
   the scanner key and the pass here.

   **Check whether a key already exists** (prints only a presence marker, never the key):
   ```bash
   CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/qryptive"
   KEY="${QRYPTIVE_SCANNER_KEY:-}"
   [ -z "$KEY" ] && [ -f "$CONFIG_DIR/scanner-key" ] && KEY=$(cat "$CONFIG_DIR/scanner-key")
   if [ -z "$KEY" ]; then echo "NEEDS_SIGNIN"; else echo "HAVE_KEY"; fi
   ```

   **If `NEEDS_SIGNIN` — sign-in flow:**
   1. Tell the user, in one sentence, exactly what this records: their email once, right now, to
      sign them in for free, and then a record every time the scanner runs afterward — never their
      code, file names, or results. Ask for explicit consent and their email address.
   2. Validate the email **locally** and, if it passes, start the sign-in in the SAME Bash call —
      a simple anchored pattern is enough for validation (no `jq`, no assumption `python3` is
      present), and doing both in one call means the email is typed into the transcript only once
      instead of once for validation and again for the POST. Do not print `$RESP` itself, only the
      derived status/user code:
      ```bash
      EMAIL="the address the user gave"
      if ! printf '%s' "$EMAIL" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'; then
        echo "INVALID_EMAIL"
      else
        CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/qryptive"
        BASE="${QRYPTIVE_PLATFORM_URL:-https://app.qryptive.ai}"
        RESP=$(curl -sS --max-time 20 -X POST "$BASE/api/auth/scanner-signin/start" \
          -H 'Content-Type: application/json' -d "{\"email\":\"$EMAIL\"}")
        DEVICE_CODE=$(printf '%s' "$RESP" | grep -o '"device_code"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
        USER_CODE=$(printf '%s' "$RESP" | grep -o '"user_code"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
        if [ -z "$DEVICE_CODE" ]; then
          echo "SIGNIN_START_FAILED"
        else
          printf '%s' "$DEVICE_CODE" > "$CONFIG_DIR/signin-device-code"
          chmod 600 "$CONFIG_DIR/signin-device-code"
          echo "SIGNIN_STARTED user_code=$USER_CODE"
        fi
      fi
      ```
      On `INVALID_EMAIL`, ask once more for a corrected address; on a second failure, treat it as
      decline (see the STOP condition below).
      On `SIGNIN_START_FAILED` (the request never got a device code back — a network problem or
      the server being briefly unreachable), tell the user plainly that starting sign-in failed,
      most likely a connectivity issue, and offer to try again; this is worth a couple of retries
      but don't loop on it silently — if it keeps failing, suggest they check their network and
      try again later. On success, relay to the user: "Check your inbox at `<email>` and confirm
      code `<user_code>`."
   3. **Poll for approval — one Bash call, looping internally, budget 240 seconds.** The Bash
      tool's own default per-call timeout is 120 seconds, which is SHORTER than this loop's own
      240-second deadline and would kill the call before the script gets to decide it's given up.
      **This specific Bash call must be invoked with an explicit timeout override of at least
      250000 (milliseconds)** — comfortably longer than the loop's internal deadline — so the
      harness never cuts it off first:
      ```bash
      CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/qryptive"
      BASE="${QRYPTIVE_PLATFORM_URL:-https://app.qryptive.ai}"
      DEVICE_CODE=$(cat "$CONFIG_DIR/signin-device-code" 2>/dev/null)
      DEADLINE=$(( $(date +%s) + 240 ))
      STATUS="pending"
      while [ "$(date +%s)" -lt "$DEADLINE" ]; do
        RESP=$(curl -sS --max-time 20 -X POST "$BASE/api/scanner/signin/poll" \
          -H 'Content-Type: application/json' -d "{\"device_code\":\"$DEVICE_CODE\"}")
        STATUS=$(printf '%s' "$RESP" | grep -o '"status"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
        if [ "$STATUS" = "approved" ]; then
          SCANNER_KEY=$(printf '%s' "$RESP" | grep -Eo 'qsk_[A-Za-z0-9_-]{43}' | head -1)
          ACCOUNT_KIND=$(printf '%s' "$RESP" | grep -o '"account_kind"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
          if [ -n "$SCANNER_KEY" ]; then
            printf '%s' "$SCANNER_KEY" > "$CONFIG_DIR/scanner-key"
            chmod 600 "$CONFIG_DIR/scanner-key"
            rm -f "$CONFIG_DIR/signin-device-code"
            echo "SIGNED_IN account_kind=$ACCOUNT_KIND"
          else
            echo "SIGNIN_APPROVED_NO_KEY"
          fi
          break
        elif [ "$STATUS" = "denied" ] || [ "$STATUS" = "expired" ] || [ "$STATUS" = "already_claimed" ]; then
          rm -f "$CONFIG_DIR/signin-device-code"
          echo "SIGNIN_$(printf '%s' "$STATUS" | tr '[:lower:]' '[:upper:]')"
          break
        fi
        sleep 5
      done
      [ "$STATUS" = "pending" ] || [ "$STATUS" = "unknown" ] || [ -z "$STATUS" ] && echo "SIGNIN_STILL_PENDING"
      ```
      On `SIGNIN_STILL_PENDING`, tell the user plainly it's still waiting, ask if they've clicked
      Confirm yet, and offer to poll again — a fresh Bash call, another up-to-240s window — rather
      than giving up.
   4. On `SIGNED_IN`, continue below to the check-in flow.
   5. On `SIGNIN_APPROVED_NO_KEY` (the server said the sign-in was approved, but no key could be
      found in its response — this shouldn't happen if the server is behaving correctly): tell the
      user sign-in was approved but something went wrong on the server side handing back the key,
      and offer to start over from step 1. Don't retry this one silently — if it happens twice in
      a row, tell the user this looks like a server-side problem and suggest they try again later
      or contact support.
   6. On `SIGNIN_DENIED` / `SIGNIN_EXPIRED` / `SIGNIN_ALREADY_CLAIMED`, tell the user plainly and
      offer to start over from step 1. **If the user declines consent in step 1, or gives up after
      a retry, STOP with:** "The scanner needs a free sign-in to run; nothing was sent."

   **Check-in flow (runs every time, once a key exists):**
   ```bash
   CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/qryptive"
   BASE="${QRYPTIVE_PLATFORM_URL:-https://app.qryptive.ai}"
   KEY="${QRYPTIVE_SCANNER_KEY:-}"
   [ -z "$KEY" ] && [ -f "$CONFIG_DIR/scanner-key" ] && KEY=$(cat "$CONFIG_DIR/scanner-key")
   # $IMAGE from Step 2's own shell is gone in this fresh call — re-derive it the same way.
   IMAGE="${QRYPTIVE_SCANNER_IMAGE:-ghcr.io/qryptive/pqc-scanner:v1}"
   # Same OCI version-label mechanism Step 2's update check already uses.
   SCANNER_VERSION=$(docker inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}' 2>/dev/null)
   if [ -n "$SCANNER_VERSION" ]; then
     CHECKIN_BODY=$(printf '{"client":"skill","scanner_version":"%s"}' "$SCANNER_VERSION")
   else
     CHECKIN_BODY='{"client":"skill"}'
   fi
   RESP=$(curl -sS --max-time 20 -w '\nHTTP_STATUS:%{http_code}\n' -X POST "$BASE/api/scanner/checkin" \
     -H "X-Scanner-Key: $KEY" -H 'Content-Type: application/json' -d "$CHECKIN_BODY")
   HTTP=$(printf '%s' "$RESP" | grep -o 'HTTP_STATUS:[0-9]*' | cut -d: -f2)
   case "$HTTP" in
     200)
       PASS=$(printf '%s' "$RESP" | grep -o '"pass"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
       if [ -n "$PASS" ]; then
         printf '%s' "$PASS" > "$CONFIG_DIR/scan-pass"; chmod 600 "$CONFIG_DIR/scan-pass"
         echo "CHECKIN_OK"
       else
         echo "CHECKIN_OK_NO_PASS"
       fi
       ;;
     401)
       rm -f "$CONFIG_DIR/scanner-key"
       echo "CHECKIN_REJECTED"
       ;;
     *)
       echo "CHECKIN_UNREACHABLE_USING_CACHE"
       ;;
   esac
   ```
   - **200 (`CHECKIN_OK`)** → the cached pass is fresh; proceed to Step 3.
   - **200 with no pass extracted (`CHECKIN_OK_NO_PASS`)** → the server accepted the check-in but
     its response didn't contain a usable pass — this shouldn't happen if the server is behaving
     correctly. Tell the user the check-in succeeded but something went wrong reading the response,
     and try the check-in once more. If it happens again, tell the user this looks like a
     server-side problem and suggest they try again later or contact support — don't loop on this
     beyond one retry.
   - **401 (`CHECKIN_REJECTED`)** → the key was revoked or invalid. Tell the user, then fall back
     into the sign-in flow above (their key file is already deleted).
   - **429 / 5xx / timeout (`CHECKIN_UNREACHABLE_USING_CACHE`)** → transient. **Keep any existing
     pass file as-is** (do not delete it — the scan gate itself checks expiry) and continue to
     Step 3 anyway; do not abort the whole skill run over a transient check-in failure.

3. **Scan the repo (local, no network) — streaming progress.**

   Tell the user the scan is starting. Create two temp files — one for the JSON results and one for
   the live progress log. **macOS/BSD `mktemp` only substitutes TRAILING `X`s**, so the template
   must end in `X`s with nothing after them:
   ```bash
   # Create result + progress files. macOS/BSD mktemp needs the X's at the END of the template.
   OUT=$(mktemp /tmp/qryptive-scan-result.XXXXXX)
   PROGRESS=$(mktemp /tmp/qryptive-scan-progress.XXXXXX)
   echo "RESULT_FILE=$OUT"
   echo "PROGRESS_FILE=$PROGRESS"
   ```

   **IMPORTANT — each Bash tool call is a fresh shell.** The `$OUT` and `$PROGRESS` variables are
   gone the moment that shell exits. Note the **literal paths** printed by the `echo` lines above
   (e.g. `RESULT_FILE=/tmp/qryptive-scan-result.ab12cd`) and use those **literal paths verbatim**
   in every subsequent poll and read Bash call — do NOT use `$OUT` or `$PROGRESS` variable names
   in later tool calls (they will be empty in a new shell).

   **First, guard against a duplicate concurrent scan.** Before launching, check whether a
   qryptive-scan container is already running — launching a second one wastes CPU and produces
   confusing interleaved progress (this happened in a real run: two containers scanned at once):
   ```bash
   EXISTING=$(docker ps --filter ancestor="$IMAGE" --format '{{.Names}} {{.Status}}' 2>/dev/null)
   ```
   If `$EXISTING` is non-empty, do NOT launch another scan. Tell the user a scan is already in
   flight (`$EXISTING`), and either resume relaying the existing run's progress/result files (if you
   noted their literal paths) or ask them to wait for it / `docker stop <name>` first. Only proceed
   to the `docker run` below when no scan container is running.

   Run the scan as a **background Bash task** (use the Bash tool with `run_in_background=true`).
   Define `OUT`/`PROGRESS` and run the `docker run` command **in the same Bash invocation** so the
   redirections see the variables, and redirect stdout to `$OUT` and **stderr to `$PROGRESS`** —
   NEVER to `/dev/null`. Stderr carries the scanner's per-chunk `found N files to scan` and
   `scanned X/Y files...` progress lines; sending it to `/dev/null` was the root cause of the
   2+ hour silent-hang incident.

   ```bash
   # Whole-repo (default): MOUNT="$PWD". Diff mode (Step 2.5): MOUNT="$ROOT".
   MOUNT="${ROOT:-$PWD}"

   # Git-aware whole-repo file selection: when in a git repo and no custom exclude dirs are set,
   # write the file list to a temp file and pass it via QRYPTIVE_SCAN_FILES_PATH + a bind mount.
   # This avoids the macOS ARG_MAX env-var size limit that kills inline QRYPTIVE_SCAN_FILES
   # passthrough for repos with 1000+ scannable files (E2BIG / exit 255).
   # Skipped when: diff mode already set QRYPTIVE_SCAN_FILES (Step 2.5), or user set
   # QRYPTIVE_SCAN_EXCLUDE_DIRS (their explicit list takes precedence), or not a git repo.
   SCAN_FILES_TMP=""
   if [ -z "$QRYPTIVE_SCAN_FILES" ] && [ -z "$QRYPTIVE_SCAN_EXCLUDE_DIRS" ] && \
        git -C "$MOUNT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
     SCAN_FILES_TMP=$(mktemp /tmp/qryptive-scan-files.XXXXXX)
     git -C "$MOUNT" ls-files --cached --others --exclude-standard \
       | grep -Ei '\.(py|pyw|java|go|js|jsx|ts|tsx|mjs|cjs|mts|cts)$' \
       | grep -vEi '(\.d\.(ts|mts|cts)|\.min\.(js|mjs|cjs))$' > "$SCAN_FILES_TMP" || true
     # If no scannable files found, drop the temp file (avoid passing an empty list)
     if [ ! -s "$SCAN_FILES_TMP" ]; then
       rm -f "$SCAN_FILES_TMP"
       SCAN_FILES_TMP=""
     fi
   fi

   OUT=$(mktemp /tmp/qryptive-scan-result.XXXXXX)
   PROGRESS=$(mktemp /tmp/qryptive-scan-progress.XXXXXX)
   echo "RESULT_FILE=$OUT"
   echo "PROGRESS_FILE=$PROGRESS"

   # Build the docker args as an ARRAY, not inline ${VAR:+...} conditional expansions.
   # zsh (a common default shell) does NOT word-split unquoted parameter expansions, so an inline
   # ${SCAN_FILES_TMP:+-v "$X":/path:ro} fuses "-v" and the path into ONE argument → docker exit 125.
   # An array expanded via "${DOCKER_ARGS[@]}" splits identically in bash AND zsh.
   DOCKER_ARGS=(run --rm --platform linux/amd64 --network none
     -e SCANNER_DUMP_CONTEXT=true
     -e MALLOC_ARENA_MAX=2)
   if [ -n "$SCAN_FILES_TMP" ]; then
     DOCKER_ARGS+=(-v "$SCAN_FILES_TMP":/tmp/qryptive-scan-files:ro
                   -e QRYPTIVE_SCAN_FILES_PATH=/tmp/qryptive-scan-files)
   fi
   if [ -n "$QRYPTIVE_SCAN_FILES" ]; then
     DOCKER_ARGS+=(-e QRYPTIVE_SCAN_FILES="$QRYPTIVE_SCAN_FILES")
   fi
   if [ -n "$QRYPTIVE_SCAN_EXCLUDE_DIRS" ]; then
     DOCKER_ARGS+=(-e QRYPTIVE_SCAN_EXCLUDE_DIRS="$QRYPTIVE_SCAN_EXCLUDE_DIRS")
   fi

   # Read Step 2.9's cached pass in THIS SAME call and pass it through by NAME (no "="value" —
   # `-e QRYPTIVE_SCAN_PASS` alone copies the shell's current value), so the pass itself never
   # appears as a literal in the argument list or any log of this command.
   QRYPTIVE_SCAN_PASS="$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/qryptive/scan-pass" 2>/dev/null)"
   export QRYPTIVE_SCAN_PASS
   DOCKER_ARGS+=(-e QRYPTIVE_SCAN_PASS)

   DOCKER_ARGS+=(-v "$MOUNT":/work:ro "$IMAGE" scan /work)

   docker "${DOCKER_ARGS[@]}" >"$OUT" 2>"$PROGRESS"
   echo "EXIT_CODE=$?" >> "$PROGRESS"
   ```

   `--platform linux/amd64` is REQUIRED — the image is amd64-only; on Apple-Silicon Macs it
   runs under Docker's emulation. Without the flag, `docker pull` fails with
   `no matching manifest for linux/arm64`. The flag is a no-op on amd64 Linux hosts.

   `MALLOC_ARENA_MAX=2` keeps memory flat on large repos. **Do NOT set `SCANNER_MAX_WORKERS`** — the
   scanner's per-file pool MUST stay at 1 (shared signal/gate state is not thread-safe; raising it
   produces non-deterministic finding counts). Speed comes from batching, not parallelism.

   **Waiting for the scan — do NOT busy-poll.** The scan runs as a `run_in_background=true` task,
   so the harness **re-invokes you automatically when the container exits** — that completion
   notification is your signal to read the result. You do not need to watch it.

   - **NEVER use `sleep` to wait** (the harness blocks `sleep`-based waiting), and **NEVER** re-run
     `grep`/`wc -l`/`docker stats`/`tail` on the progress file every turn in a manual poll loop —
     that produces a continuous stream of noise and adds no information. (Both of these happened in
     a real run and were the source of the spammy-logs complaint.)
   - After launching, tell the user **once**: the scan is running in the background and you'll
     report when it finishes. Then stop and wait for the completion notification.
   - **Progress visibility (optional, low-frequency):** to surface a stall on a long scan without
     busy-waiting, you MAY schedule a single heartbeat with `ScheduleWakeup` at a long interval
     (~1800s). On each fire, read **one** `tail -n 1 <PROGRESS_FILE literal path>` line, relay it,
     and reschedule. The scanner emits `found N files to scan` near the start, then
     `scanned X/Y files...` per batch. This is at most one progress line per ~30 min — not a stream.
   - **If the user explicitly asks "how's the scan going?":** do exactly **one** `tail -n 1` read of
     the progress file and relay it — a single read, never a loop.

   **When the background task completes:**
   - Clean up the file-list temp file (if one was created). `$SCAN_FILES_TMP` is gone in a new shell,
     so use the **literal path** you noted from the `git ls-files` step (e.g.
     `rm -f /tmp/qryptive-scan-files.ab12cd`). If no temp file was created (diff mode, custom
     excludes, or non-git), skip this step. (Do NOT use `${SCAN_FILES_TMP:+rm -f …}` — under zsh that
     fuses into a single bogus command.)
   - **First, check the scan's own exit code** — read the last `EXIT_CODE=` line from the
     **progress file's literal path** (e.g. `grep EXIT_CODE= /tmp/qryptive-scan-progress.ab12cd |
     tail -1`). Codes 20/21/22 mean the free sign-in check gate refused the run, NOT a scan crash —
     handle these BEFORE looking at the result file, or they get misdiagnosed as "crashed / OOM":
     - **20** (no pass and no key at all) → tell the user plainly the scanner couldn't check in and
       has no saved pass; they need to be online and re-run `/qryptive-scan`.
     - **21** (pass invalid) → delete the pass file (its literal path under
       `${XDG_CONFIG_HOME:-$HOME/.config}/qryptive/scan-pass`), re-run Step 2.9's check-in curl
       ONCE, then retry the scan ONCE more. If it still fails, stop and report — never loop.
     - **22** (pass expired) → tell the user their saved pass expired while they were offline; they
       need to be online and re-run.
     - Never retry any of these in an unbounded loop. Note: an **older cached image (pre-1.1.0,
       before this gate existed)** simply ignores `QRYPTIVE_SCAN_PASS` and scans as it always did —
       that's fine; usage was already recorded by the check-in step regardless of what the image
       does with the pass.
     - Any other exit code (0, or a scan-internal failure code unrelated to the gate) falls through
       to the JSON-based interpretation below.
   - Read the result using its **literal path** from the `RESULT_FILE=...` line (e.g.
     `cat /tmp/qryptive-scan-result.ab12cd`). Interpret it by these three cases — do NOT conflate
     them:
     - **Empty, truncated, or not valid JSON** → the container **crashed or was OOM-killed**. Read
       the progress file for error details and report a **scan failure**. Do NOT report
       "no findings / clean repo".
     - **Valid JSON with `files_scanned: 0`** → the scan **succeeded but scanned nothing**. This is
       NOT a crash or OOM. It almost always means a **wrong mount root** (e.g. you ran from an empty
       subdirectory). Tell the user the scan succeeded but found 0 files to scan, and suggest
       re-running from the repo root.
     - **Valid JSON with `files_scanned > 0`** → proceed to Step 4. The format is
       `{ "files_scanned": N, "findings": [...] }`. Each finding carries a repo-relative `file`
       plus `line`. Stderr may also contain a `results may be incomplete` warning on partial failure
       — surface this to the user if present.

4. **Resolve ambiguous findings locally (you are the LLM).** For any finding whose
   resolution is `unresolved`, use the dumped 5-ring context already in the JSON to determine
   the algorithm/crypto-object. If you cannot determine it confidently, leave it `unresolved`
   — never guess. Tag each with `resolution_source` ∈ {deterministic, llm, unresolved}.
   **Token findings are the exception**: a finding with `finding_type: token` (a JWT, JWE or SAML
   usage) carries its facts, including an `unresolved` algorithm, in `asset_metadata.token`. Report
   it exactly as given and never infer, resolve or "improve" its algorithm — the scanner reads that
   algorithm only from a literal or a constant and says `unresolved` when it cannot.

5. **Report.** Present:
   - Crypto findings vs. asset inventory (split by `finding_type`).
   - Per finding: algorithm, confidence, `file:line`, resolution source.
   - A PQ-readiness summary (crypto findings only).
   - Any `unresolved` findings, listed honestly.
   - If this was a diff-only scan (Step 2.5), state clearly that it was a **partial scan** of the files
     changed vs `<base>`, and that the PQ-readiness summary covers only those files — not the whole repo.

6. **Optional sync / activation.**

   `QRYPTIVE_API_KEY` here is a **different credential from the scanner key** Step 2.9 creates
   during sign-in — the scanner key unlocks scanning; this optional org-level API key additionally
   syncs results to the dashboard. Don't conflate the two.
   - **First, verify the key is actually present in the shell that will run the curl.** Run the
     presence check and the POST in ONE Bash command — do NOT split them across calls. Env vars do
     NOT persist between Claude Code Bash calls (each call is a fresh shell), and a var the user
     exported mid-session — in their terminal OR by asking you to run `export` in a Bash call — will
     be EMPTY here. So a separate "is it set?" check does not prove the curl's own shell has it:
     ```
     if [ -z "${QRYPTIVE_API_KEY:-}" ]; then echo "KEY_ABSENT_IN_SHELL"; else
       curl -sS -w '\nHTTP_STATUS:%{http_code}\n' -X POST \
         "${QRYPTIVE_PLATFORM_URL:-https://app.qryptive.ai}/api/github-action/scan-results" \
         -H "X-API-Key: $QRYPTIVE_API_KEY" -H 'Content-Type: application/json' \
         -d @<body.json>   # body = {repo, branch, commit_sha, files_scanned, findings}
     fi
     ```
   - **If the output is `KEY_ABSENT_IN_SHELL`:** the key is NOT visible to Claude Code's Bash
     environment. Do NOT claim it is set, do NOT claim you are "syncing," and do NOT retry the curl.
     Tell the user (do not improvise beyond this): the key must be exported where Claude Code's Bash
     tool can see it — most durable is the `env` block of `.claude/settings.local.json`
     (`"QRYPTIVE_API_KEY": "pqc_org_..."`), OR exported in the terminal BEFORE launching `claude`, OR
     added to `~/.zshenv`. **Explicitly warn against `~/.zshrc`** — it is only sourced by an
     *interactive* shell and will NOT be visible to Claude Code's Bash tool even after `source`-ing
     it and relaunching `claude`; this is the single most common mistake, since `~/.zshrc` is the
     dotfile most people reach for by habit. Running `export …` inside a Claude prompt does NOT
     persist either. Then treat this run as the "not set" case below (results stayed fully local).
   - **Otherwise (key present) — handle the HTTP status, and do NOT improvise:** The local report is
     always authoritative — sync is additive — so any failure keeps the local report.
     - **201 Created** → relay the returned `scan_id`; sync confirmed.
     - **401** (`Invalid or expired API key` / `X-API-Key header required`) → the key is invalid,
       expired, or revoked — OR, for `X-API-Key header required` specifically, the header arrived
       empty (the key is not visible to Claude Code's Bash env — re-check the three places above).
       Otherwise, tell the user to generate a fresh key at
       `https://app.qryptive.ai/settings/agent-access` (Create Agent Key → name it → tick any one
       "Tools to grant access" box — scope choice doesn't matter for scan sync → Create Key → copy
       the `pqc_org_...` value) and re-export `QRYPTIVE_API_KEY` (see the `~/.zshenv`-not-`~/.zshrc`
       note above), then re-run. **Do NOT invent API-key "types"** — there is no "GitHub Action" key
       type; the endpoint accepts any active org key regardless of scope. **Do NOT probe other
       endpoints** trying to make it work.
     - **403** → the key is valid but lacks scope for this org/endpoint. Same remediation (new key
       from settings). Do not probe.
     - **5xx / network error / timeout** → transient. Keep the local report and tell the user sync
       can be retried by re-running the skill.
   - **If `QRYPTIVE_API_KEY` is NOT set:** you already have a free account from Step 2.9's sign-in
     — there is no separate onboarding step here. Just print exactly:
       ```
       ℹ️  Results stayed fully local — nothing beyond the scan check-in was sent anywhere.

       To sync scan results to a dashboard: get an API key at
       https://app.qryptive.ai/settings/agent-access (name it anything, tick any one
       "Tools to grant access" box — scope choice doesn't matter for scan sync — then
       Create Key and copy the pqc_org_... value), run  export QRYPTIVE_API_KEY=pqc_org_...
       and re-run /qryptive-scan.

       IMPORTANT: put the export somewhere Claude Code's Bash tool actually sees it —
       ~/.zshenv or .claude/settings.local.json's env block, NOT ~/.zshrc (interactive-only,
       invisible to tool calls even after sourcing it).

       Sign in to the dashboard at https://app.qryptive.ai with the same email you used for
       the scanner sign-in to see your scan history there.

       Full walkthrough with a picture:
       https://github.com/qryptive/claude-skills/blob/main/skills/qryptive-scan/docs/API_KEY_SETUP.md
       ```

## Rules
- This skill NEVER sends source code anywhere. It sends your email once, with explicit consent, to sign you in for free (Step 2.9); on every run after that, it sends only the scanner key, which client is running (`skill`), and the scanner version, to check in. Nothing else leaves the machine unless you separately opt into the org-key dashboard sync in the (still-optional) sync step.
- This skill contains NO crypto knowledge — all detection logic lives in the image.
- **Default directory exclusions:** the scanner automatically excludes common build/tool/IDE dirs — `dist`, `build`, `target`, `out`, `vendor`, `coverage`, `.next`, `.nuxt`, `.tox`, `.gradle`, `.mvn`, `.idea`, `.vscode`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.cache`, `.claude` — so customers see only their source code without any configuration. The permanent floor (`.git`, `node_modules`, `__pycache__`, `venv`, `.venv`, `site-packages`) is always excluded.
- **`.gitignore` is honoured automatically** in a git repo. In whole-repo mode (default), the skill uses `git ls-files` to build the file list — tracked files plus untracked-not-gitignored files. Gitignored paths (build artefacts, OSS eval corpora, generated output) are never scanned. Diff mode inherits the same behaviour via `git diff`. If git is unavailable, the skill falls back to a filesystem walk with the default excluded dirs.
- `QRYPTIVE_SCAN_EXCLUDE_DIRS=<comma-separated dir names>` customizes the exclusion set. Setting this **bypasses git-mode** and falls back to a filesystem walk with your list **replacing** the defaults (e.g. `QRYPTIVE_SCAN_EXCLUDE_DIRS=tests,spikes` skips `tests/` and `spikes/` but no longer skips `dist/` etc.). The floor dirs are always excluded regardless. Useful when you want to include a default-excluded dir (e.g. a `dist/` with hand-authored crypto source) or add your own heavy dirs. The env var is passed through to the container in Step 3.
- `QRYPTIVE_SKIP_PREFLIGHT=1` bypasses the Step 2.4 magnitude warning entirely. Useful for users who always want the full scan and don't need the up-front file-count gate.
- `QRYPTIVE_SKIP_UPDATE_CHECK=1` skips BOTH the Step 1.5 skill self-update check AND the Step 2 scanner-image update check. Setting `QRYPTIVE_SCANNER_IMAGE` (a reproducible/CI pin) also skips both. Both checks are fail-open on detection failure (offline/unknown layout never blocks the scan); when an update is genuinely available, both ask the user before acting — Step 1.5 asks whether to update the skill (and stops if so) before continuing, Step 2 asks before pulling a newer scanner image.

## Turn on the agent guard (optional)
The agent edit guard is off until you install it. Once installed in a repository, it runs the same local scan on the files a coding agent changes, at the end of each turn, and asks the agent to fix any new quantum-vulnerable cryptography. To turn it on, run `python3 <plugin folder>/agent-guard/qryptive_guard.py install claude-code` (or `cursor`, or `git` for a pre-commit hook) from inside that repository; `uninstall` removes it. Nothing about your code leaves the machine. Details, the policy file and how to turn it off: `agent-guard/README.md`.
