# r1.sh : the commands of the R1 run, for bash (Git Bash). For one step
# by hand; r1-run.ps1 runs the whole of it.
#   source .github/r1-by-hand/r1.sh
#   R1_EVIDENCE and R1_TOOLS say where the transcripts and the tools are
#   (C:\r1-evidence and C:\r1-tools without them).
R1="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R1="$(cygpath -m "$R1")"
EV="${R1_EVIDENCE:-C:/r1-evidence}"
REPO="$(cd "$R/../.." && pwd)"
REPO="$(cygpath -m "$REPO")"
TOOLS="${R1_TOOLS:-C:/r1-tools}"
PWSH="$TOOLS/PowerShell-7.7.0/pwsh.exe"
ACC="$REPO/.github/windows-acceptance.ps1"

# r1_json <text> : the text as a JSON string.
r1_json() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# r1_run <name> <out-file> <exe> [argument ...]
# Runs one command elevated and shows its transcript: a header, every
# line the command wrote, and its exit code. Paths with spaces in them
# are to be given in double quotes.
r1_run() {
    local name="$1" out="$2" exe="$3"
    shift 3
    local args="$*"
    # Every launch has a file of its own: two that run at the same time
    # must not write over each other's (seen: the second took the first).
    local spec
    mkdir -p "$EV"
    spec="$EV/step-$(date +%s%N).json"
    {
        printf '{\n'
        printf '  "name": %s,\n' "$(r1_json "$name")"
        printf '  "out": %s,\n' "$(r1_json "$out")"
        printf '  "exe": %s,\n' "$(r1_json "$exe")"
        printf '  "arguments": %s,\n' "$(r1_json "$args")"
        printf '  "folder": "%s",\n' "$REPO"
        printf '  "noBuildEnvironment": false\n'
        printf '}\n'
    } > "$spec"
    # Git Bash turns a word that begins with / into a path. All paths
    # here are Windows paths already, so the turning is off.
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' R1_STEP="$spec" R1_EVIDENCE="$EV" R1_TOOLS="$TOOLS" \
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$R1/r1-launch.ps1"
}

# r1_script <name> <out-file> <script.ps1> [argument ...]
# The same, with a PowerShell 7 script as the command.
r1_script() {
    local name="$1" out="$2" script="$3"
    shift 3
    r1_run "$name" "$out" "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$script" "$@"
}

# r1_step <out-file> <step>
# Runs one step of the acceptance script of the repository.
r1_step() {
    r1_run "step $2" "$1" "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$ACC" -Step "$2"
}

# r1_parse <script.ps1> [...]
# Says whether a script parses under Windows PowerShell 5.1 and under the
# PowerShell 7 that runs it elevated.
r1_parse() {
    for f in "$@"; do
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$R1/parse-one.ps1" -Path "$(cygpath -w "$f")" || return 1
        "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w "$R1/parse-one.ps1")" -Path "$(cygpath -w "$f")" || return 1
    done
}
