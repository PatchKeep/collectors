#!/bin/sh
# patkp-inventory.sh: write one PatchKeep source's inventory on the
# owner's own machine and review it with `patkp collect --review`.
#
# It reads the repository locally with tools that are already installed and
# never gives PatchKeep repository access. It installs nothing, sends no
# request (npm runs --offline, Go with GOPROXY=off and GOTOOLCHAIN=local),
# passes no secret from the environment to the tools it runs, and sends the
# inventory only with --send. When it cannot produce an inventory it trusts
# it stops, keeps the previous inventory file and exits 1.
#
# Usage:
#   patkp-inventory.sh --setup FILE [--dir DIR] [--collector PATH]
#       unpack the console's setup file into ~/.patkp/<source>/ (or DIR)
#       with `patkp collect --setup`, which writes source.json,
#       source.token and inbound-ca.pem (600) and removes FILE
#   patkp-inventory.sh --config SOURCE.json [--repo DIR]
#       [--stack auto|npm|pnpm|yarn|go-modules|go-binary|python|sbom|host] [--sbom FILE]
#       [--goos OS] [--goarch ARCH] [--collector PATH]
#       [--scheduled] [--send] [--full] [--plain]
#   patkp-inventory.sh --explain
#
#   --config     the source's collector config; its "input" is where the
#                inventory is written (for go-binary, the binary to read)
#   --repo       the repository or module directory (default: .)
#   --stack      skip detection: npm (package-lock.json), go-modules
#                (go.mod), go-binary (the config's binary), python
#                (uv.lock or pinned requirements.txt) or sbom (a
#                CycloneDX or SPDX JSON file you made yourself, --sbom FILE)
#                or host (the operating system's installed packages: dpkg
#                on Debian and Ubuntu, apk on Alpine, rpm on the Red Hat
#                family, Fedora, Amazon Linux and SUSE, Homebrew on macOS;
#                never detected, always named); pnpm and yarn only say
#                what to do instead
#   --goos, --goarch  the platform Go module recipes resolve for
#   --collector  the patkp binary (default: the patkp beside this
#                script, as in ~/.patkp/bin, else patkp on PATH)
#   --scheduled  print counts only, never package names, one dated line
#                (for cron, systemd and CI logs); run
#                `patkp collect --config ... --scheduled` after it
#   --send       after a clean review, send with `patkp collect`
#   --full       also print the exact request(s), byte for byte
#   --plain      no colour and no spinner, even in a terminal
#   --explain    say what each step does and never does, run nothing
#
# Output: numbered steps, a spinner on a step that can take
# more than a second, ✓ ✗ ! endings and an exact Next command. Colour and
# the spinner only when standard output is a terminal, NO_COLOR is unset,
# TERM is set and not dumb, and neither --scheduled nor --plain is given;
# otherwise the same words as plain lines ("ok", "x", "!"), and no control
# code ever reaches a file, a pipe, cron or a CI log.
#
# Exit status: 0 ready (or sent), 1 refused, nothing changed, 2 usage.
# Documentation: https://patkp.com/docs
set -euf
umask 077
# The owner's locale decides only whether ✓ and the spinner can be shown;
# every tool runs with LC_ALL=C.
owner_locale=${LC_ALL:-${LC_CTYPE:-${LANG:-}}}
LC_ALL=C
export LC_ALL

say() { printf '%s\n' "$*"; }
# A word as the owner can paste it: single-quoted only when it holds a
# character the shells read specially.
q() {
  case "$1" in
    *[!A-Za-z0-9_./:=@%+,-]*|'') printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf '%s' "$1" ;;
  esac
}
qcmd() {
  sep=
  for w in "$@"; do printf '%s' "$sep"; q "$w"; sep=' '; done
}
usage() {
  say "usage: patkp-inventory.sh --setup FILE [--dir DIR] [--collector PATH]" >&2
  say "   or: patkp-inventory.sh --config SOURCE.json [--repo DIR] [--stack auto|npm|pnpm|yarn|go-modules|go-binary|python|sbom|host] [--sbom FILE] [--goos OS] [--goarch ARCH] [--collector PATH] [--scheduled] [--send] [--full] [--plain]" >&2
  say "   or: patkp-inventory.sh --explain" >&2
  say "note:  internal helper invoked by patkp and scheduled jobs; run 'patkp' directly for interactive use." >&2
  exit 2
}

# Bare invocation in an interactive terminal launches the guided CLI.
if [ $# -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
  _beside="$(dirname "$0")/patkp"
  if [ -x "$_beside" ]; then
    exec "$_beside"
  elif command -v patkp >/dev/null 2>&1; then
    exec patkp
  fi
fi

config= repo=. stack=auto sbom= goos= goarch= collector= scheduled=0 send=0 setup= dir= hostkind= inferred=0
plain=0 full=0 explain=0 stack_given=
# Pre-scan for --scheduled so usage errors never echo private argument values
# into scheduled/cron logs.
_pre_scheduled=0
_pre_skip=0
for _arg in "$@"; do
  if [ "$_pre_skip" = 1 ]; then
    _pre_skip=0
    continue
  fi
  case "$_arg" in
    --config|--repo|--stack|--sbom|--goos|--goarch|--collector|--setup|--dir) _pre_skip=1 ;;
    --scheduled) _pre_scheduled=1 ;;
  esac
done
while [ $# -gt 0 ]; do
  case "$1" in
    --config|--repo|--stack|--sbom|--goos|--goarch|--collector|--setup|--dir)
      if [ $# -lt 2 ]; then
        [ "$_pre_scheduled" = 0 ] && say "patkp-inventory.sh: missing value for $1" >&2
        usage
      fi
      case "$1" in
        --config) config=$2 ;; --repo) repo=$2 ;; --stack) stack=$2 stack_given=$2 ;; --sbom) sbom=$2 ;;
        --goos) goos=$2 ;; --goarch) goarch=$2 ;; --collector) collector=$2 ;;
        --setup) setup=$2 ;; --dir) dir=$2 ;;
      esac
      shift 2 ;;
    --scheduled) scheduled=1; shift ;;
    --send) send=1; shift ;;
    --plain) plain=1; shift ;;
    --full) full=1; shift ;;
    --explain) explain=1; shift ;;
    *)
      if [ "$_pre_scheduled" = 0 ]; then
        case "$1" in
          -?*)
            _bad_opt=${1%%=*}
            case "$_bad_opt" in
              -*[!A-Za-z0-9_-]*|-|--) _bad_opt= ;;
            esac
            if [ -n "$_bad_opt" ] && [ "${#_bad_opt}" -le 32 ]; then
              say "patkp-inventory.sh: unknown option: $_bad_opt" >&2
            else
              say "patkp-inventory.sh: unexpected argument" >&2
            fi ;;
          *)
            say "patkp-inventory.sh: unexpected argument" >&2 ;;
        esac
      fi
      usage ;;
  esac
done

# --- display ------------------------------------------------------------
deco=0 deco_err=0 utf=0 width=80
if [ "$scheduled" = 0 ] && [ "$plain" = 0 ] && [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ -n "${TERM:-}" ] && [ "${TERM:-}" != dumb ]; then
  deco=1
  [ -t 2 ] && deco_err=1
fi
if [ "$deco" = 1 ]; then
  case "$owner_locale" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*|'') utf=1 ;; esac
fi
case "${COLUMNS:-}" in
  ''|*[!0-9]*) [ -t 1 ] && width=$(stty size 2>/dev/null </dev/tty | cut -d' ' -f2) || true ;;
  *) width=$COLUMNS ;;
esac
case "$width" in ''|*[!0-9]*) width=80 ;; esac
[ "$width" -ge 40 ] || width=40
[ "$width" -le 160 ] || width=160
esc=$(printf '\033')
paint() { # colour text: only when decorated (stdout) or decorated_err (stderr)
  if [ "$on" = 1 ]; then printf '%s[%sm%s%s[0m' "$esc" "$1" "$2" "$esc"; else printf '%s' "$2"; fi
}
on=$deco
# wrap N TEXT: lines of at most N columns, broken at spaces.
wrap() {
  printf '%s\n' "$2" | fold -s -w "$1" | sed 's/ *$//'
}
# mark KIND: the two-column mark and its space ("✓  ", "ok ", "x  ", "!  ").
mark() {
  case "$1:$utf" in
    ok:1) paint 32 "✓"; printf '  ' ;;
    ok:0) paint 32 ok; printf ' ' ;;
    no:1) paint 31 "✗"; printf '  ' ;;
    no:0) paint 31 x; printf '  ' ;;
    *) paint 33 '!'; printf '  ' ;;
  esac
}
# line KIND TEXT: a result under a step; the continuation lines up.
line() {
  # --scheduled prints its one dated line and nothing else.
  [ "$scheduled" = 0 ] || return 0
  k=$1; shift
  first=1
  wrap $((width - 10)) "$*" | while IFS= read -r l; do
    if [ "$first" = 1 ]; then printf '      %s%s\n' "$(mark "$k")" "$l"; first=0
    else printf '         %s\n' "$l"; fi
  done
}
ok() { spin_stop; line ok "$*"; }
warn() { spin_stop; line note "$*"; }
text() { # INDENT TEXT
  spin_stop
  [ "$scheduled" = 0 ] || return 0
  n=$1; shift
  wrap $((width - n - 1)) "$*" | sed "s/^/$(printf "%${n}s" '')/"
}
# fit N TEXT: shortened in the middle to N columns (a path keeps its start
# and its file name).
fit() {
  printf '%s\n' "$2" | awk -v n="$1" '{ if (length($0) <= n || n < 5) { print; next }
    h = int((n - 1) / 2); t = n - 1 - h; print substr($0, 1, h) "…" substr($0, length($0) - t + 1) }'
}
tilde() {
  case "$1" in "$HOME"/*) say "~/${1#"$HOME"/}" ;; *) say "$1" ;; esac
}
pl() { # N ONE MANY: "1 module", "1,284 modules"
  if [ "$1" = 1 ]; then say "1 $2"; else say "$(th "$1") $3"; fi
}
th() { # thousands separators
  awk -v n="$1" 'BEGIN { s = n ""; o = ""; while (length(s) > 3) { o = "," substr(s, length(s) - 2) o; s = substr(s, 1, length(s) - 3) } print s o }'
}
title() {
  [ "$scheduled" = 1 ] && return 0
  t="PatchKeep inventory · $(fit $((width - 24)) "$(tilde "$config_dir")")"
  paint 1 "$t"; printf '\n\n'
}
stepn=0
# step NAME NOTE: " 2/5  Reading the lockfile          offline, nothing installed"
step() {
  spin_stop
  [ "$scheduled" = 1 ] && return 0
  stepn=$((stepn + 1))
  h=" $stepn/5  $1"
  [ -n "${2:-}" ] || { say "$h"; return 0; }
  pad=$((37 - ${#h})); [ "$pad" -ge 2 ] || pad=2
  room=$((width - ${#h} - pad))
  if [ "$room" -lt 12 ]; then
    say "$h"; printf '      %s\n' "$(paint 2 "$(fit $((width - 6)) "$2")")"
  else
    printf '%s%*s%s\n' "$h" "$pad" '' "$(paint 2 "$(fit "$room" "$2")")"
  fi
}
# The spinner: on a step that can take more than a second, with elapsed
# seconds; drawn only when decorated, removed before the next line, and
# the cursor shown again on every exit, Ctrl-C included.
spin_pid=
tick=0.2
sleep 0.01 2>/dev/null || tick=1
spin() {
  [ "$deco" = 1 ] || return 0
  spin_stop
  printf '%s[?25l' "$esc"
  (
    t0=$(date +%s) i=0
    while :; do
      if [ "$utf" = 1 ]; then
        case $((i % 10)) in 0) f="⠋" ;; 1) f="⠙" ;; 2) f="⠹" ;; 3) f="⠸" ;; 4) f="⠼" ;; 5) f="⠴" ;; 6) f="⠦" ;; 7) f="⠧" ;; 8) f="⠇" ;; *) f="⠏" ;; esac
      else
        case $((i % 4)) in 0) f='|' ;; 1) f='/' ;; 2) f='-' ;; *) f='\' ;; esac
      fi
      printf '\r%s[K      %s %s … %ss' "$esc" "$(paint 33 "$f")" "$1" $(($(date +%s) - t0))
      i=$((i + 1))
      sleep "$tick" 2>/dev/null || sleep 1
    done
  ) &
  spin_pid=$!
}
spin_stop() {
  [ -n "$spin_pid" ] || return 0
  kill "$spin_pid" 2>/dev/null || true
  wait "$spin_pid" 2>/dev/null || true
  spin_pid=
  printf '\r%s[K%s[?25h' "$esc" "$esc"
}
# Commands for the Next block: the first segment is the program, each
# later one an option with its value; printed on one line when it fits,
# otherwise one option per line with " \", never cut.
cmd_new() { cmdbuf=$(qcmd "$@"); }
cmd_opt() { cmdbuf="$cmdbuf
$(qcmd "$@")"; }
next_open=0
next_say() { # TEXT
  spin_stop
  [ "$scheduled" = 0 ] || return 0
  if [ "$next_open" = 0 ]; then
    say ""
    first=1
    wrap $((width - 9)) "$*" | while IFS= read -r l; do
      if [ "$first" = 1 ]; then printf ' %s   %s\n' "$(paint 1 Next)" "$l"; first=0; else printf '        %s\n' "$l"; fi
    done
    next_open=1
  else
    wrap $((width - 9)) "$*" | sed 's/^/        /'
  fi
}
next_cmd() { # CMDBUF
  [ "$scheduled" = 0 ] || return 0
  one=$(printf '%s\n' "$1" | tr '\n' ' ' | sed 's/ $//')
  if [ ${#one} -le $((width - 10)) ]; then
    printf '          %s\n' "$one"
  else
    printf '%s\n' "$1" | awk '{ if (NR > 1) printf " \\\n            %s", $0; else printf "          %s", $0 } END { printf "\n" }'
  fi
}
# this_cmd [EXTRA...]: this run's own command, with real paths, as the
# owner can paste it, plus EXTRA options.
this_cmd() {
  cmd_new "$helper_path"
  cmd_opt --collector "$collector"
  cmd_opt --config "$config"
  if [ "$stack" = host ] || [ "$stack_given" = host ]; then cmd_opt --stack host
  else
    [ -z "$repo" ] || cmd_opt --repo "$repo"
    case "$stack_given" in ''|auto|host) ;; *) cmd_opt --stack "$stack_given" ;; esac
  fi
  if [ -n "$sbom" ]; then
    if sbom_dir=$(CDPATH= cd -- "$(dirname -- "$sbom")" 2>/dev/null && pwd); then
      cmd_opt --sbom "${sbom_dir%/}/$(basename -- "$sbom")"
    else
      cmd_opt --sbom "$sbom"
    fi
  fi
  [ -z "$goos" ] || cmd_opt --goos "$goos"
  [ -z "$goarch" ] || cmd_opt --goarch "$goarch"
  [ $# = 0 ] || cmd_opt "$@"
}
# A refusal's Next, set by the caller before refuse; by default, fix what
# was named and run the same command again.
nx_say= nx_cmd= nx_set=0
# What a refusal says last: before the new inventory is kept, the
# previous one stands; after it, the inventory is written and any spooled
# run waits on this machine.
footer="Nothing was sent. Your previous inventory is unchanged."
hint() { nx_say=$1 nx_cmd=${2:-} nx_set=1; }
now() { date '+%Y-%m-%d %H:%M:%S %z'; }
require_readable_file() { # FILE
  rerr=$( ( exec <"$1" ) 2>&1 ) || {
    case "$rerr" in
      *[Oo]"peration not permitted"*|*[Pp]"ermission denied"*)
        refuse "cannot read input file (permission denied — on macOS, background jobs cannot read Desktop, Documents, Downloads, or iCloud Drive; move the repo or file to e.g. ~/dev and re-run Schedule rescan)" ;;
    esac
    refuse "cannot read input file; check file permissions and try again"
  }
}
refuse() {
  spin_stop
  if [ "$scheduled" = 1 ]; then
    # One dated line, counts only (callers never put a name in it).
    say "$(now) patkp-inventory: $*; nothing was sent, the previous inventory file is unchanged." >&2
    exit 1
  fi
  {
    on=$deco_err
    # Standard error that is not a terminal gets the plain marks too.
    [ "$deco_err" = 1 ] || utf=0
    line no "$*"
    say ""
    say " $footer"
    if [ "$nx_set" = 0 ] && [ -n "${helper_path:-}" ] && [ -n "${collector:-}" ]; then
      this_cmd; hint "Fix what is named above, then run the same command again:" "$cmdbuf"
    fi
    if [ "$nx_set" = 1 ]; then
      next_say "$nx_say"
      # Several commands are separated by a line "@@" and the words that
      # lead to the next one ("@@then send:").
      rest=$nx_cmd
      while [ -n "$rest" ]; do
        case "$rest" in
          *"
@@"*)
            next_cmd "${rest%%"
@@"*}"
            rest=${rest#*"
@@"}
            [ -z "${rest%%"
"*}" ] || next_say "${rest%%"
"*}"
            rest=${rest#*"
"} ;;
          *) next_cmd "$rest"; rest= ;;
        esac
      done
    fi
  } >&2
  exit 1
}

if [ "$explain" = 1 ]; then
  say "PatchKeep inventory · what each step does"
  say ""
  for s in \
    "1  Looking at the repository|Finds which lockfile or module file it has (package-lock.json, go.mod, uv.lock, requirements.txt), or reads the Go binary or this machine's package list that you named.|read a file outside the repository, the binary or the package database." \
    "2  Reading the lockfile|Asks npm (--offline, --package-lock-only), go list (GOPROXY=off, GOTOOLCHAIN=local), python3 (offline stdlib parser on uv.lock or pinned requirements.txt), dpkg-query and apt-cache, the apk database and apk --no-network policy, rpm -qa, or brew list and its install receipts what is installed or locked.|install, build or run anything from the repository, contact a registry, or pass on a token or key from your environment. (go list may update metadata files of modules already in your module cache; it downloads nothing.)" \
    "3  Writing the inventory|Writes the inventory file the config names, readable only by you; the previous one comes back if a later step refuses.|write inside the repository unless that path is git-ignored." \
    "4  Checking what may be sent|Runs patkp collect --review: what would be sent, what stays on this machine and why.|send anything. Workspace, linked and private names stay local until you choose." \
    "5  Review, or sending with --send|Without --send: stops, and shows the exact next command. With --send: sends only the rows the review showed (ecosystem, name, version) to the PatchKeep address in source.json, and says Accepted with the time, or that the run is kept for the next attempt.|send a held name, a path, or anything from your environment."
  do
    n=${s%%|*}; rest=${s#*|}; does=${rest%%|*}; never=${rest#*|}
    say " $n"
    text 6 "Does: $does"
    text 6 "Never: $never"
    say ""
  done
  text 1 "--scheduled prints one dated line with counts only, never a package name. Colour and the spinner appear only in a terminal, and never with NO_COLOR, TERM=dumb, --plain or --scheduled."
  exit 0
fi

# The setup file: the collector validates and unpacks it.
if [ -n "$setup" ]; then
  [ -z "$config" ] && [ "$scheduled" = 0 ] && [ "$send" = 0 ] || usage
  if [ -z "$collector" ]; then
    collector=$(command -v patkp 2>/dev/null || command -v patchkeep 2>/dev/null) || refuse "patkp is not on PATH; pass --collector /path/to/patkp"
  fi
  [ -x "$collector" ] || refuse "collector not executable: $collector"
  pf=; [ "$plain" = 0 ] || pf=--plain
  if [ -n "$dir" ]; then exec "$collector" collect --setup "$setup" --dir "$dir" $pf; fi
  exec "$collector" collect --setup "$setup" $pf
fi
[ -z "$dir" ] || usage
[ -n "$config" ] || usage
# pnpm and yarn are accepted so that a repository with several stacks, which
# the refusal below asks to name with --stack, gets the pnpm or yarn advice.
case "$stack" in auto|npm|pnpm|yarn|go-modules|go-binary|python|sbom|host) ;; *) usage ;; esac
[ "$scheduled" = 1 ] && [ "$send" = 1 ] && { say "patkp-inventory: --scheduled and --send do not combine; schedule 'patkp collect --config' after this script" >&2; exit 2; }
for v in "$goos" "$goarch"; do
  case "$v" in *[!a-z0-9]*) usage ;; esac
done
helper_path="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

# The tools run with this environment only: no tokens, registry
# credentials or cloud keys from the caller's environment reach them.
# HOME stays so npm and Go find their caches; npm also reads ~/.npmrc,
# but runs --offline, so it contacts no registry.
# GOPATH, GOMODCACHE and GOCACHE are passed on when set, so go finds the
# caches it normally uses, and GOPRIVATE, GONOPROXY and GONOSUMDB, so the
# private-module check below sees them. None is a credential.
safe() {
  env -i PATH="$PATH" HOME="$HOME" LC_ALL=C ${GOPATH:+GOPATH="$GOPATH"} ${GOMODCACHE:+GOMODCACHE="$GOMODCACHE"} \
    ${GOCACHE:+GOCACHE="$GOCACHE"} ${GOPRIVATE:+GOPRIVATE="$GOPRIVATE"} ${GONOPROXY:+GONOPROXY="$GONOPROXY"} \
    ${GONOSUMDB:+GONOSUMDB="$GONOSUMDB"} "$@"
}
# A tool's own words, which can name packages: shown interactively, never in
# scheduled logs.
detail() {
  [ "$scheduled" = 1 ] && return 0
  _det=$(head -3 "$2" 2>/dev/null | tr '\n' ' ' | cut -c1-240 | sed 's/[[:space:]]*$//')
  if [ -z "$_det" ] && [ -n "${3:-}" ] && [ -s "$3" ]; then
    _det=$(head -3 "$3" 2>/dev/null | tr '\n' ' ' | cut -c1-240 | sed 's/[[:space:]]*$//')
  fi
  if [ -n "$_det" ]; then
    printf ' %s said: %s' "$1" "$_det"
  fi
}

[ -n "${HOME:-}" ] || refuse "HOME is not set; npm and go need it to find their caches"
if [ ! -f "$config" ]; then
  hint "Check the path: each source's folder is named on its console page, under Add inventory. To set a source up, download its setup there."
  refuse "config file not found: $config"
fi
config_dir=$(cd -- "$(dirname -- "$config")" && pwd)
config="$config_dir/$(basename -- "$config")"
# A Go binary is read from the config's "input"; the current directory is never scanned.
case "$(tr -d '\n' <"$config" | sed -n 's/.*"format"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')" in
  go-binary) [ "$repo" = . ] || refuse "--repo does not apply to a Go binary, which the config's \"input\" names"; repo= ;;
  *)
    if [ ! -d "$repo" ]; then
      hint "Check the path to the repository; the console's commands assume it is checked out at ~/src/<project>. Pass the folder you have with --repo."
      refuse "repository directory not found: $repo"
    fi ;;
esac
held_file="$config_dir/held-names.txt"
[ -z "$repo" ] || repo=$(cd -- "$repo" && pwd)

# Reads one string field of the collector config. The collector validates
# the whole file; this only locates the paths it names.
field() {
  tr -d '\n' <"$config" | sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}
abs() {
  case "$1" in /*) say "$1" ;; '') say "" ;; *) say "$config_dir/$1" ;; esac
}
out=$(abs "$(field input)")
format=$(field format)
token=$(abs "$(field token_file)")
consent=$(abs "$(field consent_file)")
spool=$(abs "$(field spool_dir)")
[ -n "$out" ] || refuse "the config names no input file"

if [ -z "$collector" ]; then
  if [ -x "$(dirname "$helper_path")/patkp" ]; then collector="$(dirname "$helper_path")/patkp"
  elif [ -x "$(dirname "$helper_path")/patchkeep" ]; then collector="$(dirname "$helper_path")/patchkeep"
  else
    collector=$(command -v patkp 2>/dev/null || command -v patchkeep 2>/dev/null) || refuse "patkp is not on PATH; pass --collector /path/to/patkp"
  fi
fi
[ -x "$collector" ] || refuse "collector not executable: $collector"
collector="$(cd "$(dirname "$collector")" && pwd)/$(basename "$collector")"
pk_host=$(field url | sed 's,^https://,,; s,/.*$,,')

title
# Detect the stack: one source is one inventory, so a repository with two
# kinds of lockfile needs --stack.
if [ "$format" = go-binary ]; then
  step "Looking at the binary" "$(tilde "$out")"
  [ "$stack" = auto ] || [ "$stack" = go-binary ] || refuse "the config reads a Go binary (\"format\": \"go-binary\"); use --stack go-binary or change the config"
  stack=go-binary
elif [ "$stack" = go-binary ]; then
  step "Looking at the binary" "$(tilde "$out")"
  refuse "--stack go-binary needs \"format\": \"go-binary\" and the binary's path as \"input\" in the config"
elif [ "$stack" = host ]; then
  step "Looking at this machine" "read-only, no root"
else
  step "Looking at the repository" "$(tilde "$repo")"
fi
found=
if [ -n "$repo" ]; then
  [ -f "$repo/package-lock.json" ] || [ -f "$repo/npm-shrinkwrap.json" ] && found="$found npm"
  [ -f "$repo/pnpm-lock.yaml" ] && found="$found pnpm"
  [ -f "$repo/yarn.lock" ] && found="$found yarn"
  [ -f "$repo/go.mod" ] || [ -f "$repo/go.work" ] && found="$found go-modules"
  [ -f "$repo/uv.lock" ] || [ -f "$repo/requirements.txt" ] && found="$found python"
fi
if [ "$stack" = auto ]; then
  [ -n "$sbom" ] && stack=sbom
fi
if [ "$stack" = auto ]; then
  set -- $found
  case $# in
    0)
      if [ -f "$repo/poetry.lock" ] || [ -f "$repo/Pipfile.lock" ]; then
        hint "Poetry (poetry.lock) and Pipenv (Pipfile.lock) are not parsed natively yet. Export a CycloneDX SBOM (or uv.lock / pinned requirements.txt) and pass --sbom FILE, or use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”."
        refuse "poetry.lock / Pipfile.lock is not natively parsed; use uv.lock, pinned requirements.txt, or pass a CycloneDX SBOM with --sbom FILE"
      fi
      subfound=
      set +f
      for sub in "$repo"/*; do
        [ -d "$sub" ] || continue
        base=${sub##*/}
        case "$base" in .git|node_modules|target|.venv|venv|dist|build|__pycache__) continue ;; esac
        subtags=
        if [ -f "$sub/package-lock.json" ] || [ -f "$sub/npm-shrinkwrap.json" ]; then subtags="$subtags npm"; fi
        [ -f "$sub/pnpm-lock.yaml" ] && subtags="$subtags pnpm"
        [ -f "$sub/yarn.lock" ] && subtags="$subtags yarn"
        [ -f "$sub/go.mod" ] && subtags="$subtags go"
        if [ -f "$sub/uv.lock" ] || [ -f "$sub/requirements.txt" ]; then subtags="$subtags python"; fi
        [ -f "$sub/poetry.lock" ] && subtags="$subtags poetry"
        [ -f "$sub/Cargo.lock" ] && subtags="$subtags rust"
        [ -n "$subtags" ] && subfound="$subfound${subfound:+, }./$base (${subtags# })"
      done
      set -f
      if [ -n "$subfound" ]; then
        hint "Found lockfiles in subdirectories: $subfound. Each source is one inventory: pass one folder with --repo, and add a separate source in the console for any other stack or folder. For Rust, Poetry, pnpm, yarn or anything else, use Manual setup → “Coding agent (multi-stack / other)” in the console's Add inventory dialog."
        refuse "no supported lockfile at $repo; found lockfiles in subdirectories (pass a subfolder with --repo)"
      fi
      if [ -f "$repo/package.json" ]; then
        this_cmd; hint "Make the lockfile yourself in this folder with npm install --package-lock-only (it may contact your registry), review it, then run the same command again:" "$cmdbuf"
        refuse "package.json has no lockfile. Run 'npm install --package-lock-only' yourself (it may contact your registry), review the lockfile, then run this again"
      fi
      hint "If this source is another part of the repository, pass that folder with --repo. For Rust, Ruby, .NET, PHP or Java, or anything else, use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”."
      refuse "no package-lock.json, pnpm-lock.yaml, yarn.lock, go.mod, uv.lock or requirements.txt in $repo. PatchKeep covers npm, Go and Python here; the console's coding-agent prompt covers the other ecosystems" ;;
    1) stack=$1 ;;
    *)
      several=
      for st in $found; do
        stack_given=$st; this_cmd; several="$several${several:+
@@or:
}$cmdbuf"
      done
      stack_given=
      hint "Each source is one inventory. Choose the stack this source covers, and give the other its own source in the console:" "$several"
      refuse "found several stacks ($found ). Each source is one inventory: pass --stack and, for a second stack, use a second source" ;;
  esac
fi
case "$stack" in
  pnpm)
    hint "Export a CycloneDX SBOM with pnpm/cyclonedx (for example: npx @cyclonedx/cyclonedx-npm --output-file sbom.cdx.json) and pass --sbom sbom.cdx.json, or use the coding-agent prompt in the console's Add inventory dialog under Manual setup → “Coding agent (multi-stack / other)”."
    refuse "pnpm lockfile found. npm cannot read pnpm-lock.yaml and this script does not run pnpm or corepack (corepack downloads). Export a CycloneDX SBOM and pass --sbom FILE, or use the console's coding-agent prompt" ;;
  yarn)
    [ -f "$repo/yarn.lock" ] || refuse "no yarn.lock in $repo"
    require_readable_file "$repo/yarn.lock"
    if grep -q '^__metadata:' "$repo/yarn.lock"; then
      hint "Yarn Berry (v2+) lockfiles are not parsed natively yet. Export a CycloneDX SBOM (for example: yarn dlx @cyclonedx/cyclonedx-yarn --output-file sbom.cdx.json) and pass --sbom sbom.cdx.json, or use the coding-agent prompt in the console's Add inventory dialog under Manual setup → “Coding agent (multi-stack / other)”."
      refuse "Yarn Berry (v2+) yarn.lock found; only Yarn classic (v1) is parsed natively offline. Export a CycloneDX SBOM and pass --sbom FILE, or use the console's coding-agent prompt"
    fi ;;
  sbom) [ -n "$sbom" ] || refuse "--stack sbom needs --sbom FILE"; [ -f "$sbom" ] || refuse "SBOM file not found: $sbom" ;;
esac
case "$stack:$format" in
  npm:|npm:cyclonedx|yarn:|yarn:cyclonedx|sbom:|sbom:cyclonedx|sbom:spdx|go-modules:|go-modules:projection|go-binary:go-binary|python:|python:cyclonedx|host:|host:cyclonedx) ;;
  *) refuse "the config's \"format\" is \"$format\", which does not fit the $stack recipe; set it to \"\"" ;;
esac
case "$stack" in
  npm) [ -f "$repo/npm-shrinkwrap.json" ] && ok "npm-shrinkwrap.json found: npm" || ok "package-lock.json found: npm" ;;
  yarn) ok "yarn.lock found: Yarn classic (v1)" ;;
  go-modules)
    if [ -f "$repo/go.work" ]; then
      [ -f "$repo/go.mod" ] && ok "go.mod and go.work found: a Go workspace" || ok "go.work found: a Go workspace"
    else
      ok "go.mod found: Go modules"
    fi ;;
  go-binary) ok "Go binary: $(tilde "$out")" ;;
  python)
    if [ -f "$repo/uv.lock" ]; then ok "uv.lock found: Python"
    elif [ -f "$repo/requirements.txt" ]; then ok "requirements.txt found: Python"
    elif [ -f "$repo/poetry.lock" ] || [ -f "$repo/Pipfile.lock" ]; then
      hint "Poetry (poetry.lock) and Pipenv (Pipfile.lock) are not parsed natively yet. Export a CycloneDX SBOM and pass --sbom FILE, or use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”."
      refuse "no uv.lock or requirements.txt in $repo (poetry.lock / Pipfile.lock is not natively parsed)"
    else
      refuse "no uv.lock or requirements.txt in $repo. Generate uv.lock or a pinned requirements.txt (exact == pins), or pass --sbom FILE"
    fi ;;
  sbom) ok "your SBOM: $(tilde "$sbom")" ;;
esac

# Inventories, tokens, consent and the spool name private packages or grant
# a write; none of them belongs in version control.
tracked() {
  d=$(dirname "$1")
  [ -d "$d" ] || return 1
  command -v git >/dev/null 2>&1 || return 1
  git -C "$d" rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 1
  if git -C "$d" ls-files --error-unmatch -- "$1" >/dev/null 2>&1; then return 0; fi
  ! git -C "$d" check-ignore -q -- "$1" 2>/dev/null
}
for f in "$token" "$consent" "$spool"; do
  [ -n "$f" ] || continue
  if tracked "$f"; then refuse "$f is inside a Git work tree and not ignored. Move it outside the repository or add it to .gitignore"; fi
done
if [ "$stack" != go-binary ] && tracked "$out"; then
  refuse "the inventory path $out is inside a Git work tree and not ignored. Point the config's \"input\" outside the repository (for example ~/.patkp/) or add it to .gitignore"
fi
if [ -f "$token" ]; then
  # Never read: only its permission bits are checked.
  case "$(ls -ln "$token" | cut -c5-10)" in
    ------) ;;
    *)
      cmd_new chmod 600 "$token"; c1=$cmdbuf; this_cmd
      hint "Make it readable only by you:" "$c1
@@then run the same command again:
$cmdbuf"
      refuse "the token file is readable by other users; run: chmod 600 \"$token\"" ;;
  esac
fi

# Non-Go, non-npm and non-Python parts of the repository are not covered; say so.
note=
[ "$stack" = host ] || [ -z "$repo" ] || for f in Dockerfile Containerfile requirements.txt pyproject.toml Gemfile.lock Cargo.lock composer.lock pom.xml build.gradle; do
  [ "$stack" = python ] && case "$f" in requirements.txt|pyproject.toml) continue ;; esac
  [ -f "$repo/$f" ] && note="$note $f"
done

outdir=$(dirname "$out")
[ "$format" = go-binary ] || mkdir -p "$outdir"
new="$out.new.$$"
# A Go binary is only read: the run's own files go to the source's folder,
# never beside the binary, whose directory may not be the owner's to write
# (/usr/local/bin).
[ "$format" != go-binary ] || new="$config_dir/binary-review.$$"
prev="$out.previous.$$"
installed=0
cleanup() {
  spin_stop
  rm -rf "$new.d"
  rm -f "$new" "$new.tmp" "$new.err" "$new.fb.err" "$new.lock" "$new.check" "$new.pkgs" "$new.names" "$new.pol" "$new.polg" "$new.orig" "$new.pre" "$new.cand" "$new.man" "$new.taps" "$new.review" "$new.sent"
  if [ "$installed" = 1 ]; then
    # A refusal after the new file was put in place restores the old one.
    if [ -f "$prev" ]; then mv -f "$prev" "$out"; else rm -f "$out"; fi
  fi
  rm -f "$prev"
}
trap cleanup EXIT
# Ctrl-C: the spinner stops, the cursor comes back, the previous inventory
# stays (cleanup), and the owner is told so.
interrupted() {
  spin_stop
  [ "$scheduled" = 1 ] || say " Stopped. Nothing was sent. Your previous inventory is unchanged." >&2
  exit 130
}
trap interrupted INT
trap 'exit 1' HUP TERM

# npm cross-check, run with node, which ships with npm. It prints the
# workspace, linked and unresolved package names (they have no registry
# download, so the collector cannot tell them from public packages), then the production
# packages the lockfile lists that the SBOM lacks.
npm_check='
const fs = require("fs");
const lock = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const bom = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const have = new Set((bom.components || []).map((c) => decodeURIComponent((c.purl || "").replace(/^pkg:npm\//, ""))));
const pkgs = lock.packages || {};
const links = new Set(), prod = new Set(), dev = new Set(), unres = new Set();
for (const [key, v] of Object.entries(pkgs)) {
  if (key === "") continue;
  const name = v.name || key.slice(key.lastIndexOf("node_modules/") + 13);
  if (v.link || !key.includes("node_modules/")) { if (name) links.add(name); continue; }
  // Without "resolved" the SBOM names no download location. A registry
  // package (a version, no link) then comes from the registry npm is
  // configured with, which the script checks per scope below; anything
  // else would look public and is held.
  if (!v.resolved && !v.inBundle) { if (v.version) unres.add(name); else links.add(name); }
  if (!v.dev && !v.devOptional && !v.extraneous && v.version) prod.add(name + "@" + v.version);
  else if ((v.dev || v.devOptional) && !v.extraneous && v.version) dev.add(name + "@" + v.version);
}
for (const n of links) console.log("link " + n);
for (const n of unres) if (!links.has(n)) console.log("unresolved " + n);
for (const p of prod) if (!have.has(p) && !links.has(p.slice(0, p.lastIndexOf("@")))) console.log("missing " + p);
if (prod.size === 0 && dev.size > 0) console.log("dev_only " + dev.size);
else if (prod.size > 0 && dev.size > 0) {
  let devOnly = 0;
  for (const d of dev) if (!prod.has(d)) devOnly++;
  if (devOnly > 0) console.log("dev_omitted " + devOnly);
}
'

# the go.mod files a Go module listing reads, relative to the
# repository: go.mod, or each "use" directory of the repository's go.work.
# go.work is read as text, comments dropped, block-aware.
go_mods() {
  if [ "$gowork" = off ]; then say go.mod; return; fi
  tr -d '\r' <"$repo/go.work" | sed 's,//.*,,' | awk '
    { gsub(/^[ \t]+|[ \t]+$/, "") }
    $0 == "" { next }
    inuse { if ($0 == ")") { inuse = 0; next } print $1; next }
    depth { if ($0 == ")") depth = 0; next }
    ($1 == "use" && $2 == "(") || $0 ~ /^use[ \t]*\($/ { inuse = 1; next }
    $1 == "use" && NF >= 2 { print $2; next }
    /\($/ { depth = 1 }' | tr -d '"' | while read -r d; do
      d=${d#./}
      case "$d" in ''|.) say go.mod ;; /*|*..*) say "?" ;; *) say "${d%/}/go.mod" ;; esac
    done
}
# Package patterns for go list in workspace mode: when go.work
# lists subdirectories such as ./app without ".", "go list ./..." fails with
# "directory prefix . does not contain modules listed in go.work".
go_list_targets() {
  if [ "$gowork" = off ]; then say "./..."; return; fi
  go_mods | while read -r gm; do
    case "$gm" in
      go.mod) say "./..." ;;
      "?"|"") ;;
      */go.mod) say "./${gm%/go.mod}/..." ;;
    esac
  done
}
# One go.mod as text: its single top-level go line ("-" when there is none,
# more than one, or one in an unexpected form) and whether any top-level
# toolchain directive appears ("true"/"false"). Inside blocks such as
# require ( ... ) nothing counts.
go_line() {
  [ -f "$1" ] || { say "- false"; return; }
  tr -d '\r' <"$1" | sed 's,//.*,,' | awk '
    { gsub(/^[ \t]+|[ \t]+$/, "") }
    $0 == "" { next }
    depth { if ($0 == ")") depth = 0; next }
    /\($/ { if ($1 == "go") bad = 1; if ($1 == "toolchain") tc = 1; depth = 1; next }
    $1 == "go" { n++; if (NF == 2) v = $2; else bad = 1; next }
    $1 == "toolchain" { tc = 1 }
    END { if (n != 1 || bad || v == "") v = "-"; printf "%s %s\n", v, (tc ? "true" : "false") }'
}

# One go.mod's top-level module path, used locally to hold same-org
# sibling modules private by default when GOPRIVATE is unset. Never sent.
go_module_path() {
  [ -f "$1" ] || return 0
  tr -d '\r' <"$1" | sed 's,//.*,,' | awk '
    { gsub(/^[ \t]+|[ \t]+$/, "") }
    $0 == "" { next }
    depth { if ($0 == ")") depth = 0; next }
    /\($/ { depth = 1; next }
    $1 == "module" && NF >= 2 { m = $2; gsub(/^"|"$/, "", m); print m; exit }'
}
# Offline Go module extractor used when local go is absent or older
# than go.mod. Reads vendor/modules.txt when present, else go.mod require and
# replace blocks. Emits the same `"path" "version"` / `local` lines as go list.
go_offline_extract() {
  if [ -s "$repo/vendor/modules.txt" ]; then
    tr -d '\r' <"$repo/vendor/modules.txt" | awk '
      /^# / {
        # Formats:
        #   # mod v1.2.3
        #   # mod v1.2.3 => ./local
        #   # mod v1.2.3 => repl v1.2.4
        #   # mod => ./local
        #   # mod => repl v1.2.4
        sub(/^# /, "")
        n = split($0, f, /[ \t]+/)
        if (n >= 2 && f[2] != "=>") {
          if (n >= 4 && f[3] == "=>") {
            if (n >= 5 && f[5] ~ /^v/) printf "\"%s\" \"%s\"\n", f[4], f[5]
            else print "local"
          } else if (f[2] ~ /^v/) {
            printf "\"%s\" \"%s\"\n", f[1], f[2]
          }
        } else if (n >= 3 && f[2] == "=>") {
          if (n >= 4 && f[4] ~ /^v/) printf "\"%s\" \"%s\"\n", f[3], f[4]
          else print "local"
        }
      }'
    return 0
  fi
  # collect workspace main module paths and go.work replace directives
  # so sibling workspace modules are never emitted as external dependencies
  # and go.work replaces take precedence over member go.mod replaces.
  main_list=""
  for m in $(go_mods); do
    mp=$(go_module_path "$repo/$m")
    [ -n "$mp" ] && main_list="${main_list}${main_list:+|}$mp"
  done
  {
    for m in $(go_mods); do
      [ -f "$repo/$m" ] || continue
      printf '===MOD===\n'
      tr -d '\r' <"$repo/$m" | sed 's,//.*,,'
    done
    if [ "$gowork" != off ] && [ -f "$gowork" ]; then
      printf '===WORK===\n'
      tr -d '\r' <"$gowork" | sed 's,//.*,,'
    fi
  } | awk -v mains="$main_list" '
      BEGIN {
        nm = split(mains, ma, "|")
        for (i = 1; i <= nm; i++) if (ma[i] != "") is_main[ma[i]] = 1
      }
      $0 == "===MOD===" { inwork = 0; inreq = 0; inrep = 0; depth = 0; next }
      $0 == "===WORK===" { inwork = 1; inreq = 0; inrep = 0; depth = 0; next }
      { gsub(/^[ \t]+|[ \t]+$/, "") }
      $0 == "" { next }
      inreq {
        if ($0 == ")") { inreq = 0; next }
        if (NF >= 2) { p = $1; v = $2; gsub(/^"|"$/, "", p); if (!(p in is_main)) req[p SUBSEP v] = 1 }
        next
      }
      inrep {
        if ($0 == ")") { inrep = 0; next }
        parse_rep($0, inwork)
        next
      }
      depth { if ($0 == ")") depth = 0; next }
      !inwork && ($1 == "require" && $2 == "(" || $0 ~ /^require[ \t]*\($/) { inreq = 1; next }
      !inwork && $1 == "require" && NF >= 3 { p = $2; v = $3; gsub(/^"|"$/, "", p); if (!(p in is_main)) req[p SUBSEP v] = 1; next }
      ($1 == "replace" && $2 == "(" || $0 ~ /^replace[ \t]*\($/) { inrep = 1; next }
      $1 == "replace" { sub(/^replace[ \t]+/, ""); parse_rep($0, inwork); next }
      /\($/ { depth = 1; next }
      function parse_rep(line, is_w,    a, lhs, rhs, ln, rn, op, ov, np, nv, key) {
        if (split(line, a, /=>/) != 2) return
        gsub(/^[ \t]+|[ \t]+$/, "", a[1])
        gsub(/^[ \t]+|[ \t]+$/, "", a[2])
        ln = split(a[1], lhs, /[ \t]+/)
        rn = split(a[2], rhs, /[ \t]+/)
        if (ln < 1 || rn < 1) return
        op = lhs[1]; gsub(/^"|"$/, "", op)
        ov = (ln >= 2 ? lhs[2] : "")
        np = rhs[1]; gsub(/^"|"$/, "", np)
        nv = (rn >= 2 ? rhs[2] : "")
        key = (ov != "" ? op " " ov : op)
        if (is_w) {
          if (nv != "" && nv ~ /^v/) { wrep_p[key] = np; wrep_v[key] = nv; wrep_local[key] = 0 }
          else { wrep_local[key] = 1 }
        } else {
          if (nv != "" && nv ~ /^v/) { rep_p[key] = np; rep_v[key] = nv; rep_local[key] = 0 }
          else { rep_local[key] = 1 }
        }
      }
      END {
        for (pv in req) {
          split(pv, pva, SUBSEP)
          p = pva[1]; v = pva[2]
          k = p " " v
          if (k in wrep_local) {
            if (wrep_local[k]) print "local"
            else printf "\"%s\" \"%s\"\n", wrep_p[k], wrep_v[k]
          } else if (p in wrep_local) {
            if (wrep_local[p]) print "local"
            else printf "\"%s\" \"%s\"\n", wrep_p[p], wrep_v[p]
          } else if (k in rep_local) {
            if (rep_local[k]) print "local"
            else printf "\"%s\" \"%s\"\n", rep_p[k], rep_v[k]
          } else if (p in rep_local) {
            if (rep_local[p]) print "local"
            else printf "\"%s\" \"%s\"\n", rep_p[p], rep_v[p]
          } else if (v ~ /^v/) {
            printf "\"%s\" \"%s\"\n", p, v
          }
        }
      }'
}
# Offline Yarn classic (v1) lockfile parser: reads yarn.lock and
# optional package.json, emits CycloneDX 1.5 JSON with distribution URLs so
# patchkeep collect enforces registry checks and root-package holds.
yarn_v1_extract() {
  safe python3 - "$1" "$2" <<'PY'
import json, os, re, sys, urllib.parse

repo, out_path = sys.argv[1], sys.argv[2]
lock_path = os.path.join(repo, "yarn.lock")
pkg_path = os.path.join(repo, "package.json")

with open(lock_path, "r", encoding="utf-8", errors="replace") as f:
    lines = f.read().splitlines()

def npm_purl(name, ver):
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        p = urllib.parse.quote(scope, safe="") + "/" + urllib.parse.quote(pkg, safe="")
    else:
        p = urllib.parse.quote(name, safe="")
    return f"pkg:npm/{p}@{urllib.parse.quote(ver, safe='')}"

def parse_header_selector(header):
    # First selector before comma, stripped of surrounding quotes.
    # Handles scoped packages (@scope/pkg@^1.0.0), npm aliases
    # (alias@npm:lodash@^4.17.21, @my/alias@npm:@scope/pkg@^1.0.0), and
    # local/workspace selectors (pkg@file:../local, pkg@link:..., pkg@workspace:*).
    first = header.split(",", 1)[0].strip()
    if len(first) >= 2 and first[0] == '"' and first[-1] == '"':
        first = first[1:-1]
    if not first:
        return "", ""
    # Find the '@' that separates selector name from version/protocol spec:
    # skip leading '@' for scoped package names.
    sep = first.find("@", 1 if first.startswith("@") else 0)
    if sep <= 0:
        return "", ""
    name = first[:sep].strip()
    spec = first[sep + 1:].strip()
    if spec.startswith("npm:"):
        target = spec[4:].strip()
        tsep = target.find("@", 1 if target.startswith("@") else 0)
        if tsep > 0:
            name = target[:tsep].strip()
        elif target:
            name = target
    return name, spec

components = []
seen = set()
omitted_local = 0
cur_name = None
cur_spec = ""
cur_ver = None
cur_res = None

def is_local_ref(s):
    return s.startswith("file:") or s.startswith("link:") or s.startswith("workspace:") or s.startswith("portal:")

def flush():
    global omitted_local
    if not cur_name or not cur_ver:
        return
    if is_local_ref(cur_spec) or (cur_res and is_local_ref(cur_res)):
        omitted_local += 1
        # Emit a nameless local entry (no purl) so patchkeep collect counts it
        # in omitted_count without exposing private/local package names.
        components.append({"type": "library", "externalReferences": [{"type": "distribution", "url": "file://local"}]})
        return
    key = (cur_name, cur_ver, cur_res or "")
    if key in seen:
        return
    seen.add(key)
    comp = {"type": "library", "name": cur_name, "version": cur_ver, "purl": npm_purl(cur_name, cur_ver)}
    # preserve ALL resolved URL schemes (including http://, git+ssh://, etc.)
    # and hold entries missing a resolved URL so patchkeep collect enforces privacy rules.
    if cur_res:
        comp["externalReferences"] = [{"type": "distribution", "url": cur_res.split("#", 1)[0]}]
    elif cur_spec and ("://" in cur_spec or cur_spec.startswith("git+") or cur_spec.startswith("github:")):
        comp["externalReferences"] = [{"type": "distribution", "url": cur_spec}]
    else:
        comp["externalReferences"] = [{"type": "distribution", "url": "file://local"}]
    components.append(comp)

for raw in lines:
    if not raw or raw.startswith("#"):
        continue
    if not raw[0].isspace() and raw.endswith(":"):
        flush()
        cur_name, cur_spec = parse_header_selector(raw[:-1])
        cur_ver = None
        cur_res = None
        continue
    if not cur_name:
        continue
    # only recognize top-level entry metadata at direct indentation (2 spaces),
    # never nested dependencies blocks (4+ spaces) which may contain packages
    # literally named "version" or "resolved".
    if not (raw.startswith("  ") and not raw.startswith("   ")):
        continue
    s = raw[2:]
    m = re.match(r'^version\s+"([^"]+)"$', s)
    if m:
        cur_ver = m.group(1)
        continue
    m = re.match(r'^resolved\s+"([^"]+)"$', s)
    if m:
        cur_res = m.group(1)
        continue
flush()

doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
if os.path.isfile(pkg_path):
    try:
        pkg = json.load(open(pkg_path, "r", encoding="utf-8"))
        pname = str(pkg.get("name") or "").strip()
        pver = str(pkg.get("version") or "").strip()
        if pname:
            doc["metadata"] = {"component": {"type": "application", "name": pname, "version": pver, "purl": npm_purl(pname, pver or "0.0.0")}}
    except Exception:
        pass

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f)
    f.write("\n")
print(len(components))
PY
}
# Offline package-lock.json (lockfileVersion 2/3) fallback parser:
# reads package-lock.json directly via python3 when npm is absent or too old
# (< 10.2, e.g. Debian 12's default npm 9.2.0 or npm 10.0/10.1) for `npm sbom`.
# Emits CycloneDX 1.5 JSON with distribution URLs so patchkeep collect enforces
# registry checks and root/workspace holds offline with zero network access.
npm_has_sbom() {
  command -v npm >/dev/null 2>&1 || return 1
  command -v node >/dev/null 2>&1 || return 1
  _nv=$(safe npm --offline --version 2>/dev/null | head -1 | tr -d '[:space:]')
  case "$_nv" in
    [0-9]*.[0-9]*)
      _maj=${_nv%%.*}
      _rest=${_nv#*.}
      _min=${_rest%%.*}
      [ "$_maj" -gt 10 ] 2>/dev/null && return 0
      [ "$_maj" -eq 10 ] && [ "$_min" -ge 2 ] 2>/dev/null && return 0
      return 1 ;;
    *) return 1 ;;
  esac
}
npm_lockfile_extract() {
  safe python3 - "$1" "$2" "$3" "$4" <<'PY'
import json, os, sys, urllib.parse

lock_path, pkg_path, out_path, check_path = sys.argv[1:5]
with open(lock_path, "r", encoding="utf-8") as f:
    lock = json.load(f)

pkgs = lock.get("packages")
if not isinstance(pkgs, dict):
    sys.stderr.write("package-lock.json has no packages map (lockfileVersion 2 or 3 required)\n")
    sys.exit(1)

def npm_purl(name, ver):
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        p = urllib.parse.quote(scope, safe="") + "/" + urllib.parse.quote(pkg, safe="")
    else:
        p = urllib.parse.quote(name, safe="")
    return f"pkg:npm/{p}@{urllib.parse.quote(ver, safe='')}"

def name_from_key(path, info):
    n = str(info.get("name") or "").strip()
    if n:
        return n
    marker = "node_modules/"
    idx = path.rfind(marker)
    if idx >= 0:
        return path[idx + len(marker):].strip()
    return ""

def collect_entries(include_dev):
    comps = []
    links = set()
    seen = set()
    prod_seen = set()
    dev_seen = set()
    for path, info in pkgs.items():
        if path == "" or not isinstance(info, dict):
            continue
        is_nm = path.startswith("node_modules/") or "/node_modules/" in path
        name = name_from_key(path, info)
        ver = str(info.get("version") or "").strip()
        if info.get("extraneous"):
            continue
        if info.get("link") or not is_nm:
            if name:
                links.add(name)
            continue
        if not name or not ver:
            continue
        res = str(info.get("resolved") or "").strip()
        key = (name, ver, res)
        if not include_dev and (info.get("dev") or info.get("devOptional")):
            dev_seen.add((name, ver))
            continue
        prod_seen.add((name, ver))
        if key in seen:
            continue
        seen.add(key)
        comp = {"type": "library", "name": name, "version": ver, "purl": npm_purl(name, ver)}
        if res:
            comp["externalReferences"] = [{"type": "distribution", "url": res.split("#", 1)[0]}]
        else:
            comp["externalReferences"] = [{"type": "distribution", "url": "file://local"}]
        comps.append(comp)
    return comps, sorted(links), len(dev_seen - prod_seen)

components, links, dev_omitted = collect_entries(include_dev=False)
mode_tag = "omit_dev"
if not components:
    all_comps, all_links, _ = collect_entries(include_dev=True)
    if all_comps:
        components, links = all_comps, all_links
        dev_omitted = 0
        mode_tag = "dev_only"

doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
root_info = pkgs.get("") if isinstance(pkgs.get(""), dict) else {}
pname = str(root_info.get("name") or "").strip()
pver = str(root_info.get("version") or "").strip()
if not pname and os.path.isfile(pkg_path):
    try:
        pkg = json.load(open(pkg_path, "r", encoding="utf-8"))
        pname = str(pkg.get("name") or "").strip()
        pver = pver or str(pkg.get("version") or "").strip()
    except Exception:
        pass
meta = {}
if pname:
    meta["component"] = {
        "type": "application",
        "name": pname,
        "version": pver or "0.0.0",
        "purl": npm_purl(pname, pver or "0.0.0"),
    }
if dev_omitted > 0:
    meta["properties"] = [{"name": "patchkeep:npm:dev_omitted", "value": str(dev_omitted)}]
if meta:
    doc["metadata"] = meta

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f)
    f.write("\n")
with open(check_path, "w", encoding="utf-8") as f:
    for ln in links:
        f.write("link " + ln + "\n")
print(mode_tag)
PY
}
# A lockfile entry with no resolved URL comes from the configured registry for its
# scope. That registry is read with "npm config get", offline, from the
# repository's .npmrc and the owner's; npm_config_registry is passed on
# when set. On the public registry the entry is public; on any other it is
# held like a workspace package, since nothing in the SBOM would say so.
npm_registries() {
  grep '^unresolved ' "$new.check" | cut -d' ' -f2- >"$new.names" || true
  grep -v '^unresolved ' "$new.check" >"$new.pol" || true
  if [ -s "$new.names" ]; then
    # One npm call for the default registry and every scope's own.
    keys=$(sed -n 's,^\(@[^/]*\)/.*,\1:registry,p' "$new.names" | sort -u | tr '\n' ' ')
    # shellcheck disable=SC2086
    # With several keys npm prints "key=value" per line, with one only the
    # value; a scope without its own registry says "undefined" and follows
    # the default.
    (cd "$repo" && printf '#=none\n' && safe ${npm_config_registry:+npm_config_registry="$npm_config_registry"} \
      ${NPM_CONFIG_REGISTRY:+NPM_CONFIG_REGISTRY="$NPM_CONFIG_REGISTRY"} npm config get --offline registry $keys |
      if [ -z "$keys" ]; then sed 's/^/registry=/'; else cat; fi) >"$new.polg" 2>/dev/null ||
      printf '#=none\nregistry=unknown\n' >"$new.polg"
    awk '
      FNR == NR {
        k = substr($0, 1, index($0, "=") - 1); v = substr($0, index($0, "=") + 1)
        if (v == "undefined" || v == "") { if (k == "registry") pub["-"] = 0; next }
        p = (v == "https://registry.npmjs.org/" || v == "https://registry.npmjs.org" || v == "https://registry.yarnpkg.com/" || v == "https://registry.yarnpkg.com")
        if (k == "registry") pub["-"] = p; else pub[substr(k, 1, length(k) - 9)] = p
        next
      }
      { sc = "-"; if (substr($0, 1, 1) == "@" && index($0, "/")) { s = substr($0, 1, index($0, "/") - 1); if (s in pub) sc = s }
        if (!(sc in pub) || pub[sc] != 1) print "link " $0 }' "$new.polg" "$new.names" >>"$new.pol"
  fi
  sort -u "$new.pol" >"$new.check"
}

# npm 10 stops with EINVALIDPURLTYPE when the root package.json has no
# "version", which applications often lack (Gitea 1.23). Rather than ask
# the owner to edit the repository, npm reads a private copy of the two
# files with a stand-in version that is never sent: the root is the
# inventory's own subject, held, and Track sends a pre-release version as
# "". A workspace root is read in place, since
# npm then needs the workspace folders too.
npm_dir=
npm_copy() {
  npm_dir=$repo
  rc=0
  safe node -e 'const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.exit(p.version?0:p.workspaces?3:2)' "$repo/package.json" 2>/dev/null || rc=$?
  [ "$rc" = 2 ] || return 0
  # The copy's folder has the repository's name, which npm uses when
  # package.json has no "name" either.
  mkdir -p "$new.d/${repo##*/}"
  safe node -e '
const fs = require("fs"), [src, dst, lock] = process.argv.slice(1), v = "0.0.0-patchkeep-stand-in";
const p = JSON.parse(fs.readFileSync(src + "/package.json", "utf8")); p.version = v;
fs.writeFileSync(dst + "/package.json", JSON.stringify(p));
const l = JSON.parse(fs.readFileSync(src + "/" + lock, "utf8"));
if (l.packages && l.packages[""]) l.packages[""].version = v;
fs.writeFileSync(dst + "/" + lock, JSON.stringify(l));' "$repo" "$new.d/${repo##*/}" "$(basename "$lockfile")" || refuse "could not copy package.json for npm"
  npm_dir="$new.d/${repo##*/}"
  stand_in=1
}
npm_sbom() {
  (cd "$npm_dir" && safe npm sbom --sbom-format cyclonedx --package-lock-only --offline --ignore-scripts "$@") >"$new" 2>"$new.err"
}
# npm sbom --package-lock-only can fail with ESBOMPROBLEMS when a
# platform-excluded optional dependency (e.g. @tailwindcss/oxide-wasm32-wasi
# with cpu:["wasm32"] on arm64/x64) omits its own sub-dependencies. Verify:
# 1. Zero invalid: errors, >= 1 missing: error, every missing: has parseable required-by.
# 2. package.json root dependency maps match package-lock.json root "".
# 3. Every referenced parent exists in package-lock.json, has optional:true,
# does NOT have devOptional:true, and declares os/cpu excluding npm's own
#    Node process.platform / process.arch.
npm_esbom_optional_only() {
  safe python3 - "$1" "$2" "$3" "$4" "$5" <<'PY'
import json, os, re, sys

lock_path, pkg_path, err_path, node_platform, node_arch = sys.argv[1:6]
if not node_platform or not node_arch:
    sys.exit(1)

try:
    with open(err_path, "r", encoding="utf-8", errors="replace") as f:
        err_lines = f.read().splitlines()
except OSError:
    sys.exit(1)

if not any("ESBOMPROBLEMS" in ln for ln in err_lines):
    sys.exit(1)

inv_re = re.compile(r"^npm (?:ERR!|error) invalid:")
miss_re = re.compile(r"^npm (?:ERR!|error) missing:")
miss_parse_re = re.compile(r"^npm (?:ERR!|error) missing:\s+\S+,\s+required by\s+(.+)$")
npm_err_re = re.compile(r"^npm (?:ERR!|error)(?:\s+(.*))?$")
benign_err_re = re.compile(
    r"^(?:|code ESBOMPROBLEMS|errno\b.*|Problems were detected\b.*|A complete log of this run\b.*)$"
)

parents = set()
for raw in err_lines:
    ln = raw.strip()
    if inv_re.match(ln):
        sys.exit(1)
    if miss_re.match(ln):
        m = miss_parse_re.match(ln)
        if not m:
            sys.exit(1)
        req = m.group(1).strip()
        if "@" not in req:
            sys.exit(1)
        pname, pver = req.rsplit("@", 1)
        if not pname or not pver:
            sys.exit(1)
        parents.add((pname, pver))
        continue
    em = npm_err_re.match(ln)
    if em:
        rest = (em.group(1) or "").strip()
        if not benign_err_re.match(rest):
            # Strict allowlist: reject peer dep missing, extraneous, max depth, or unknown npm errors.
            sys.exit(1)

if not parents:
    sys.exit(1)

if not os.path.isfile(pkg_path):
    sys.exit(1)
try:
    with open(pkg_path, "r", encoding="utf-8") as f:
        pkg = json.load(f)
    with open(lock_path, "r", encoding="utf-8") as f:
        lock = json.load(f)
except Exception:
    sys.exit(1)

if not isinstance(pkg, dict) or not isinstance(lock, dict):
    sys.exit(1)
pkgs = lock.get("packages")
if not isinstance(pkgs, dict):
    sys.exit(1)
root = pkgs.get("")
if not isinstance(root, dict):
    sys.exit(1)

# Explicitly reject any missing dependency required by the root package itself,
# even if a node_modules package shares the same (name, version).
root_pairs = set()
for src in (root, pkg):
    rn = str(src.get("name") or "").strip()
    rv = str(src.get("version") or "").strip()
    if rn and rv:
        root_pairs.add((rn, rv))
if parents & root_pairs:
    sys.exit(1)

# Verify package.json root dependency declarations match package-lock.json root "".
for field in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
    pm = pkg.get(field)
    lm = root.get(field)
    if pm is None:
        pm = {}
    if lm is None:
        lm = {}
    if not isinstance(pm, dict) or not isinstance(lm, dict) or pm != lm:
        sys.exit(1)

def name_from_key(path, info):
    n = str(info.get("name") or "").strip()
    if n:
        return n
    marker = "node_modules/"
    idx = path.rfind(marker)
    if idx >= 0:
        return path[idx + len(marker):].strip()
    return ""

def npm_field_matches(allowed, current):
    if not isinstance(allowed, list) or not allowed:
        return True
    if not all(isinstance(x, str) and x for x in allowed):
        return True
    if len(allowed) == 1 and allowed[0] == "any":
        return True
    neg = [x[1:] for x in allowed if x.startswith("!")]
    pos = [x for x in allowed if not x.startswith("!")]
    if current in neg:
        return False
    if pos and "any" not in pos and current not in pos:
        return False
    return True

by_nv = {}
for path, info in pkgs.items():
    if path == "" or not isinstance(info, dict):
        continue
    nm = name_from_key(path, info)
    vr = str(info.get("version") or "").strip()
    if nm and vr:
        by_nv.setdefault((nm, vr), []).append(info)

for pair in parents:
    entries = by_nv.get(pair)
    if not entries:
        sys.exit(1)
    for info in entries:
        if info.get("optional") is not True:
            sys.exit(1)
        if info.get("devOptional") is True:
            sys.exit(1)
        os_ok = npm_field_matches(info.get("os"), node_platform)
        cpu_ok = npm_field_matches(info.get("cpu"), node_arch)
        if os_ok and cpu_ok:
            # Parent applies to npm's runtime platform -> genuinely broken tree.
            sys.exit(1)

sys.exit(0)
PY
}
npm_try_optional_fallback() {
  grep -q ESBOMPROBLEMS "$new.err" 2>/dev/null || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  _node_pa=$(safe node -e 'process.stdout.write(process.platform + " " + process.arch)' 2>/dev/null) || return 1
  _np=${_node_pa%% *}
  _na=${_node_pa#* }
  [ -n "$_np" ] && [ -n "$_na" ] && [ "$_np" != "$_node_pa" ] || return 1
  npm_esbom_optional_only "$lockfile" "$repo/package.json" "$new.err" "$_np" "$_na" || return 1
  _npm_mode=$(npm_lockfile_extract "$lockfile" "$repo/package.json" "$new" "$new.check" 2>"$new.fb.err") || return 1
  if [ "$_npm_mode" = dev_only ]; then
    mode="dev dependencies included (read directly from package-lock.json offline; npm sbom hit platform-excluded optional-dependency ESBOMPROBLEMS)"
  else
    mode="dev dependencies omitted (read directly from package-lock.json offline; npm sbom hit platform-excluded optional-dependency ESBOMPROBLEMS)"
  fi
  return 0
}
# npm 10 cannot name a root package.json that has no "version" (common for
# an application) and stops with EINVALIDPURLTYPE; that is no lockfile
# problem, and npm install would not change it.
npm_refuse() {
  # The lockfile records packages that do not satisfy the versions their
  # own package.json files ask for (nest at every tag in the collection
  # lab). npm will not list such a tree, with or without dev
  # dependencies; this script never edits or reinstalls it.
  if grep -q ESBOMPROBLEMS "$new.err"; then
    this_cmd
    hint "Either bring the lockfile up to date yourself with npm install in the repository (it contacts your registry), review the change and run the same command again; or use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”:" "$cmdbuf"
    ni=$(grep -c '^npm error invalid:' "$new.err" || true) nm=$(grep -c '^npm error missing:' "$new.err" || true)
    refuse "npm cannot list this lockfile; the lockfile may not match package.json: $nm package(s) it lacks, $ni it records at a version that does not satisfy what is asked for (npm ESBOMPROBLEMS).$(detail npm "$new.err" | sed 's/ npm error A complete log.*//') Bring the lockfile up to date yourself with npm install (it contacts your registry), review the change, then run this again; or use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”"
  fi
  if [ ! -f "$repo/package.json" ]; then
    others=
    for f in Cargo.lock poetry.lock Pipfile.lock Gemfile.lock composer.lock pom.xml build.gradle; do
      [ -f "$repo/$f" ] && others="$others $f"
    done
    if [ -n "$others" ]; then
      hint "This folder has an unusable npm lockfile without package.json, and also has:$others. For non-npm ecosystems, use the coding-agent prompt in the console's Add inventory dialog, under Manual setup → “Coding agent (multi-stack / other)”."
      refuse "npm lockfile without package.json could not be read in $repo (other lockfiles present:$others)"
    fi
    refuse "npm lockfile without package.json could not be read in $repo; npm sbom requires a valid lockfile or package.json with a \"version\""
  fi
  if grep -q EINVALIDPURLTYPE "$new.err"; then
    refuse "npm sbom cannot write an SBOM for a package.json without a \"version\" (npm EINVALIDPURLTYPE). Add one, for example \"version\": \"0.0.0\" (the app itself is held as the inventory's own subject, never sent), then run this again"
  fi
  if grep -qi 'Unknown command.*sbom' "$new.err" "$new" 2>/dev/null; then
    _nv=$(safe npm --offline --version 2>/dev/null | head -1 | tr -d '[:space:]')
    hint "Upgrade npm to 10.2+ (or install python3 for offline package-lock.json reading), then run this again."
    refuse "npm ${_nv:-installed} does not support 'npm sbom' (requires npm 10.2+)."
  fi
  refuse "$1$(detail npm "$new.err" "$new")"
}

# A missing tool: what to do, for a terminal and for cron.
# $1 is the display label; optional $2 overrides the command-v check hint.
tool_hint() {
  this_cmd
  _check=${2:-"command -v $1"}
  hint "Install $1 yourself, or run this where it is installed. A schedule runs with the PATH its line sets, which must reach $1 ($_check shows where it is). Then:" "$cmdbuf"
}

# --- host: the operating system's installed packages ---------------------
# What the distribution's package database says is installed, read with the
# system's own read-only queries. No root, no network, no configuration file
# (nginx's or any other) and no secret is read; nothing is installed.
#
# json_str: a value the grammar checks below already limited to safe
# characters; quotes and backslashes are refused there, never escaped.
# pct: percent-encodes the characters a purl must not carry raw (":" in a
# version, "+" and "@" in a qualifier, which a query decoder would read as a
# space or a separator).
pct() { say "$1" | sed 's/%/%25/g; s/:/%3A/g; s/+/%2B/g; s/@/%40/g'; }
osfield() {
  sed -n "s/^$1=//p" "$osrel" | head -1 | sed 's/^"\(.*\)"$/\1/; s/^'"'"'\(.*\)'"'"'$/\1/'
}
host_scan() {
  case "$(uname -s 2>/dev/null)" in
    Darwin) host_macos ;;
    Linux) host_linux ;;
    *) refuse "the host scan reads Debian and Ubuntu (dpkg), Alpine (apk), RPM-based systems (rpm) and macOS (Homebrew); this system is $(uname -s 2>/dev/null || say unknown). Nothing was written or sent" ;;
  esac
}
host_macos() {
  hostkind=macos
  osver=$(safe sw_vers -productVersion 2>/dev/null | tr -cd '0-9.') || osver=
  osbuild=$(safe sw_vers -buildVersion 2>/dev/null | tr -cd 'A-Za-z0-9') || osbuild=
  : >"$new.pkgs"
  if command -v brew >/dev/null 2>&1; then
    # brew list reads the local Cellar and Caskroom; it neither updates nor
    # contacts a server, and the variables keep it so.
    for kind in formula cask; do
      safe HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 brew list --versions --$kind >"$new.lock" 2>"$new.err" ||
        refuse "brew list failed.$(detail brew "$new.err")"
      grep -v -e '^$' -e '^[A-Za-z0-9@+._-][A-Za-z0-9@+._-]*\( [A-Za-z0-9.,_+:~-][A-Za-z0-9.,_+:~-]*\)\{1,\}$' "$new.lock" >/dev/null &&
        refuse "brew list printed an unexpected line; not trusted"
      awk -v k=$kind 'NF>1 { for (i = 2; i <= NF; i++) print k "\t" $1 "\t" $i }' "$new.lock" >>"$new.pkgs"
    done
    # which tap each formula and cask came from, from its own
    # install receipt (a local file brew writes at install; nothing is
    # asked of a server). Only homebrew/core formulae and homebrew/cask
    # casks are public; the collector holds any other tap, and a missing
    # or unreadable receipt ("tap not stated"), for the owner's choice.
    cellar=$(safe HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 brew --cellar 2>/dev/null) || cellar=
    caskroom=$(safe HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 brew --caskroom 2>/dev/null) || caskroom=
    while IFS='	' read -r kind name ver; do
      receipt="$cellar/$name/$ver/INSTALL_RECEIPT.json"
      [ "$kind" = cask ] && receipt="$caskroom/$name/.metadata/INSTALL_RECEIPT.json"
      tap=
      if [ -n "$cellar$caskroom" ] && [ -f "$receipt" ]; then
        tap=$(grep -o '"tap" *: *"[^"]*"' "$receipt" 2>/dev/null | head -1 | sed 's/.*"\([^"]*\)"$/\1/' | tr 'A-Z' 'a-z')
        case "$tap" in *[!a-z0-9_./-]*|*/*/*|/*|*/|'') tap= ;; */*) ;; *) tap= ;; esac
      fi
      printf '%s\t%s\t%s\t%s\n' "$kind" "$name" "$ver" "$tap"
    done <"$new.pkgs" >"$new.taps"
    mv "$new.taps" "$new.pkgs"
    brew_n=$(grep -c '^formula' "$new.pkgs" || true) cask_n=$(grep -c '^cask' "$new.pkgs" || true)
    brew_other=$(awk -F'\t' '($1 == "formula" && $4 != "homebrew/core") || ($1 == "cask" && $4 != "homebrew/cask")' "$new.pkgs" | wc -l | tr -d ' ')
  else
    brew_n=0 cask_n=0 brew_other=0
  fi
  { printf '{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":{"components":[{"type":"application","name":"patchkeep-inventory.sh --stack host"}]},'
    printf '"properties":[{"name":"patchkeep:host:system","value":"macOS %s (%s)"}]},"components":[' "$osver" "$osbuild"
    printf '{"type":"operating-system","name":"macos","version":"%s","purl":"pkg:generic/apple/macos@%s"}' "$osver" "$osver"
    awk -F'\t' '
      function pct(s) { gsub(/%/, "%25", s); gsub(/:/, "%3A", s); gsub(/\+/, "%2B", s); gsub(/@/, "%40", s); gsub(/,/, "%2C", s); return s }
      { printf ",{\"type\":\"application\",\"name\":\"%s\",\"version\":\"%s\",\"purl\":\"pkg:brew/%s%s@%s%s\"}", $2, $3, ($1 == "cask" ? "cask/" : ""), pct($2), pct($3), ($4 == "" ? "" : "?tap=" $4) }' "$new.pkgs"
    printf ']}\n'; } >"$new"
  mode="macOS $osver: $brew_n Homebrew formula versions and $cask_n casks, read with their install receipts ($brew_other from another tap or with no receipt); macOS's own components are not listed"
}
# Alpine: the installed database
# /lib/apk/db/installed (a text file apk keeps; read, never written) gives
# each package's name (P), version (V), architecture (A) and origin
# package (o), which Alpine's advisories name. Which repository the
# installed version came from is read from apk's own local indexes with
# apk --no-network policy, as apt-cache policy is on Debian: Alpine's main
# and community repositories of this release (any mirror) are the
# distribution's; any other repository, a tagged one (@edge) or none is
# not. Nothing is fetched.
host_alpine() {
  case "$vid" in
    [0-9]*.[0-9]*) ;;
    *) refuse "/etc/os-release names no Alpine release ('$vid'), as on edge; Alpine's advisories are per release. Nothing was written or sent" ;;
  esac
  case "$vid" in *[!0-9.]*) refuse "unexpected VERSION_ID in /etc/os-release; not trusted" ;; esac
  hostkind=alpine
  rel=$(say "$vid" | cut -d. -f1,2)
  apkdb=${PATCHKEEP_APK_DB:-/lib/apk/db/installed}
  [ -r "$apkdb" ] || refuse "the apk database cannot be read, so the installed packages cannot be listed. Nothing was written or sent"
  # One line per installed package: name, version, architecture, origin.
  awk '
    function flush() { if (p != "") print p "\t" v "\t" a "\t" o; p = ""; v = ""; a = ""; o = "" }
    /^$/ { flush(); next }
    substr($0, 2, 1) != ":" { next }
    { k = substr($0, 1, 1); val = substr($0, 3)
      if (k == "P") p = val; else if (k == "V") v = val; else if (k == "A") a = val; else if (k == "o") o = val }
    END { flush() }' "$apkdb" | sort -u >"$new.check"
  [ -s "$new.check" ] || refuse "the apk database lists no installed package; not trusted"
  if grep -v '^[A-Za-z0-9][A-Za-z0-9+._-]*	[0-9][0-9a-z._~-]*	[a-z0-9_]*	[A-Za-z0-9+._-]*$' "$new.check" >/dev/null; then
    refuse "the apk database holds an unexpected entry; not trusted"
  fi
  cut -f1 "$new.check" | sort -u >"$new.names"
  if command -v apk >/dev/null 2>&1; then
    safe xargs apk --no-network policy <"$new.names" >"$new.pol" 2>"$new.err" || refuse "apk policy failed.$(detail apk "$new.err")"
  else
    : >"$new.pol"
  fi
  # apk policy: "NAME policy:", then "  VERSION:", then "    REPOSITORY"
  # lines (lib/apk/db/installed for the installed version). Per package:
  # name, installed version, class: distribution, other, unknown, or
  # "infer V..." (the versions Alpine's repositories offer) when only the
  # database lists the installed version and every repository offering
  # the name is Alpine's own.
  awk -v rel="$rel" '
    function cls(r) {
      if (r == "lib/apk/db/installed") return "status"
      if (substr(r, 1, 1) == "@") return "other"
      sub(/\/$/, "", r)
      if (r ~ ("(^|/)alpine/v" rel "/(main|community)$") && r ~ /^(https?:\/\/[A-Za-z0-9.-]+(:[0-9]+)?\/|\/)/) return "distribution"
      return "other"
    }
    function flush() {
      if (pkg == "") return
      if (odd) r = "odd"
      else if (anyd > 0 && anyx == 0) r = "infer" offered
      else r = "unknown"
      print pkg "\t" installed "\t" r
      pkg = ""; installed = ""; anyd = 0; anyx = 0; offered = ""; odd = 0; cur = ""
    }
    /^[^ ].* policy:$/ { flush(); pkg = $1; next }
    pkg == "" { next }
    /^  [^ ][^ ]*:$/ { cur = substr($1, 1, length($1) - 1); next }
    /^    [^ ]/ && cur != "" {
      c = cls($1)
      if (c == "status") { installed = cur; next }
      if (c == "distribution") { anyd++; offered = offered " " cur } else anyx++
      next }
    { odd = 1 }
    END { flush() }' "$new.pol" >"$new.pre"
  # The repositories that list the installed version itself decide; the
  # policy text is read again for that, per package.
  awk -v rel="$rel" '
    function cls(r) {
      if (r == "lib/apk/db/installed") return "status"
      if (substr(r, 1, 1) == "@") return "other"
      sub(/\/$/, "", r)
      if (r ~ ("(^|/)alpine/v" rel "/(main|community)$") && r ~ /^(https?:\/\/[A-Za-z0-9.-]+(:[0-9]+)?\/|\/)/) return "distribution"
      return "other"
    }
    FNR == NR { pre[$1] = $0; split($0, f, "\t"); inst[$1] = f[2]; next }
    /^[^ ].* policy:$/ { pkg = $1; next }
    /^  [^ ][^ ]*:$/ { cur = substr($1, 1, length($1) - 1); next }
    /^    [^ ]/ && pkg in inst && cur == inst[pkg] { c = cls($1); if (c == "distribution") d[pkg] = 1; else if (c == "other") o[pkg] = 1 }
    END { for (p in pre) { split(pre[p], f, "\t"); r = f[3]
      # A line the parser did not expect: the origin is not trusted.
      if (r == "odd") r = "unknown"; else if (d[p]) r = "distribution"; else if (o[p]) r = "other"
      print p "\t" f[2] "\t" r } }' "$new.pre" "$new.pol" | sort >"$new.orig"
  # A version listed only by the database is inferred to be Alpine's
  # (superseded by a newer one in the index) when it is older than a
  # version Alpine's repositories offer; apk compares, it reads nothing.
  # The first line keeps the join below from reading an empty file as the
  # package list.
  printf '#\tunknown\n' >"$new.err"
  while IFS='	' read -r p v r; do
    case "$r" in
      infer*)
        offered=${r#infer}
        r=unknown
        for top in $offered; do
          if [ -n "$v" ] && [ "$(safe apk version -t "$v" "$top" 2>/dev/null)" = "<" ]; then r=distribution; break; fi
        done
        [ "$r" = distribution ] && inferred=$((inferred + 1)) ;;
    esac
    printf '%s\t%s\n' "$p" "$r"
  done <"$new.orig" >>"$new.err"
  mv "$new.err" "$new.orig"
  host_rk=$(safe uname -r 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9.+~_-' | cut -c1-96 || true)
  case "$host_rk" in [0-9]*) ;; *) host_rk= ;; esac
  host_rr=false
  [ -f "${PK_REBOOT_FILE:-/var/run/reboot-required}" ] && host_rr=true
  { printf '{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":{"components":[{"type":"application","name":"patchkeep-inventory.sh --stack host"}]},'
    printf '"properties":[{"name":"patchkeep:host:system","value":"%s %s"}' "$id" "$vid"
    [ -n "$host_rk" ] && printf ',{"name":"patchkeep:host:running_kernel","value":"%s"}' "$host_rk"
    printf ',{"name":"patchkeep:host:reboot_required","value":"%s"}]},"components":[' "$host_rr"
    awk -F'\t' -v vid="$vid" '
      function pct(s) { gsub(/%/, "%25", s); gsub(/:/, "%3A", s); gsub(/\+/, "%2B", s); gsub(/@/, "%40", s); return s }
      FNR == NR { o[$1] = $2; next }
      { origin = ($1 in o) ? o[$1] : "unknown"
        printf "%s{\"type\":\"library\",\"name\":\"%s\",\"version\":\"%s\",\"purl\":\"pkg:apk/alpine/%s@%s?arch=%s&distro=alpine-%s%s\",\"properties\":[{\"name\":\"patchkeep:apk:origin\",\"value\":\"%s\"}]}", \
          (n++ ? "," : ""), $1, $2, pct($1), pct($2), $3, vid, ($4 == "" ? "" : "&upstream=" pct($4)), origin }' "$new.orig" "$new.check"
    printf ']}\n'; } >"$new"
  total=$(wc -l <"$new.check" | tr -d ' ')
  for k in distribution other unknown; do
    eval "n_$k=\$(grep -v '^#' \"\$new.orig\" | cut -f2 | grep -cx $k || true)"
  done
  # A package apk policy does not list at all has no origin line: unknown.
  n_unknown=$((total - n_distribution - n_other))
  mode="$id $vid: $total installed packages read from the apk database; repository from apk's local indexes: $n_distribution from Alpine's own ($inferred of them superseded versions inferred), $n_other from another repository, $n_unknown of unknown origin"
}

# RPM systems: rpm's own database, read with
# rpm -qa (no network, no root). A package is the distribution's when its
# Vendor is the distribution's own vendor string; any other vendor is
# another publisher's, and none (or a gpg-pubkey pseudo-package, skipped)
# is unknown. The distribution's rows are sent under the release's key; the
# report says, per row, whether that release's advisories are loaded.
host_rpm() {
  case "$vid" in [0-9]*) ;; *) refuse "/etc/os-release names no numeric VERSION_ID ('$vid'); advisories are per release. Nothing was written or sent" ;; esac
  case "$vid" in *[!0-9.]*) refuse "unexpected VERSION_ID in /etc/os-release; not trusted" ;; esac
  hostkind=$id
  command -v rpm >/dev/null 2>&1 || refuse "rpm is not installed, so the package database cannot be read"
  safe rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n' >"$new.lock" 2>"$new.err" ||
    refuse "rpm -qa failed.$(detail rpm "$new.err")"
  grep -v '^gpg-pubkey	' "$new.lock" | sort -u >"$new.check" || true
  [ -s "$new.check" ] || refuse "rpm listed no installed package; not trusted"
  if grep -v '^[A-Za-z0-9][A-Za-z0-9+._-]*	[0-9][0-9]*	[0-9A-Za-z][0-9A-Za-z._+~^]*-[0-9A-Za-z][0-9A-Za-z._+~^]*	[a-z0-9_]*	[^	"\\]*$' "$new.check" >/dev/null; then
    refuse "rpm printed an unexpected line; not trusted"
  fi
  case "$id" in
    rhel) vendors='Red Hat, Inc.' ;;
    rocky) vendors='Rocky Enterprise Software Foundation' ;;
    almalinux) vendors='AlmaLinux' ;;
    centos) vendors='CentOS' ;;
    ol) vendors='Oracle America' ;;
    amzn) vendors='Amazon Linux|Amazon.com' ;;
    fedora) vendors='Fedora Project' ;;
    opensuse-leap) vendors='openSUSE' ;;
    sles) vendors='SUSE LLC <https://www.suse.com/>' ;;
  esac
  host_rk=$(safe uname -r 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9.+~_-' | cut -c1-96 || true)
  case "$host_rk" in [0-9]*) ;; *) host_rk= ;; esac
  host_rr=false
  [ -f "${PK_REBOOT_FILE:-/var/run/reboot-required}" ] && host_rr=true
  { printf '{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":{"components":[{"type":"application","name":"patchkeep-inventory.sh --stack host"}]},'
    printf '"properties":[{"name":"patchkeep:host:system","value":"%s %s"}' "$id" "$vid"
    [ -n "$host_rk" ] && printf ',{"name":"patchkeep:host:running_kernel","value":"%s"}' "$host_rk"
    printf ',{"name":"patchkeep:host:reboot_required","value":"%s"}]},"components":[' "$host_rr"
    awk -F'\t' -v id="$id" -v vid="$vid" -v vendors="$vendors" '
      function pct(s) { gsub(/%/, "%25", s); gsub(/:/, "%3A", s); gsub(/\+/, "%2B", s); gsub(/@/, "%40", s); gsub(/\^/, "%5E", s); return s }
      BEGIN { n = split(vendors, vs, "|"); for (i = 1; i <= n; i++) own[vs[i]] = 1 }
      { origin = ($5 == "" || $5 == "(none)") ? "unknown" : (($5 in own) ? "distribution" : "other")
        printf "%s{\"type\":\"library\",\"name\":\"%s\",\"version\":\"%s\",\"purl\":\"pkg:rpm/%s/%s@%s?arch=%s&epoch=%s&distro=%s-%s\",\"properties\":[{\"name\":\"patchkeep:rpm:origin\",\"value\":\"%s\"}]}", \
          (m++ ? "," : ""), $1, $3, id, pct($1), pct($3), $4, $2, id, vid, origin }' "$new.check"
    printf ']}\n'; } >"$new"
  total=$(wc -l <"$new.check" | tr -d ' ')
  n_distribution=$(cut -f5 "$new.check" | awk -v vendors="$vendors" 'BEGIN { n = split(vendors, vs, "|"); for (i = 1; i <= n; i++) own[vs[i]] = 1 } ($0 in own) { c++ } END { print c + 0 }')
  n_unknown=$(cut -f5 "$new.check" | grep -cx -e '' -e '(none)' || true)
  n_other=$((total - n_distribution - n_unknown))
  mode="$id $vid: $total installed packages read with rpm -qa; vendor: $n_distribution the distribution's, $n_other another publisher's, $n_unknown none stated"
}

host_linux() {
  osrel=${PATCHKEEP_OS_RELEASE:-/etc/os-release}
  [ -f "$osrel" ] || osrel=/usr/lib/os-release
  [ -f "$osrel" ] || refuse "no /etc/os-release: the distribution and release cannot be told, so nothing is checked. Nothing was written or sent"
  id=$(osfield ID | tr 'A-Z' 'a-z') vid=$(osfield VERSION_ID) like=$(osfield ID_LIKE)
  case "$id" in
    ubuntu|debian) ;;
    alpine) host_alpine; return 0 ;;
    rhel|rocky|almalinux|centos|ol|amzn|fedora|opensuse-leap|sles) host_rpm; return 0 ;;
    *)
      if command -v rpm >/dev/null 2>&1 || say " $id $like " | grep -qE ' (rhel|fedora|centos|rocky|almalinux|amzn|ol|suse|opensuse|sles) '; then
        n=$(safe rpm -qa 2>/dev/null | wc -l | tr -d ' ') || n=unknown
        refuse "$id $vid with $n rpm packages: the host scan reads the RPM systems it can name a release of (Red Hat Enterprise Linux, Rocky, AlmaLinux, CentOS Stream, Oracle Linux, Amazon Linux, Fedora, openSUSE Leap, SUSE); '$id' is not one of them (counted, not sent). Nothing was written or sent"
      fi
      refuse "the distribution '$id' is not one the host scan reads (Debian and Ubuntu via dpkg, Alpine via apk, RPM systems via rpm). A derivative such as Linux Mint names its own release, which its parent's advisories do not. Nothing was written or sent" ;;
  esac
  case "$vid" in
    [0-9]*) ;;
    *) refuse "/etc/os-release names no numeric VERSION_ID ('$vid'), as on Debian testing or unstable; Debian's advisories are per release. Nothing was written or sent" ;;
  esac
  case "$vid" in *[!0-9.]*) refuse "unexpected VERSION_ID in /etc/os-release; not trusted" ;; esac
  hostkind=$id
  command -v dpkg-query >/dev/null 2>&1 || refuse "dpkg-query is not installed, so the package database cannot be read"
  # One line per package the database knows: status, binary package (with
  # :arch for a foreign architecture), version, architecture, and the
  # source package and its version, which advisories name.
  safe dpkg-query -W -f '${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' \
    >"$new.lock" 2>"$new.err" || refuse "dpkg-query failed.$(detail dpkg-query "$new.err")"
  # Installed is the second status letter "i" (ii, hi for a held package)
  # and the in-between states whose files are on disk (half-installed,
  # unpacked, half-configured, awaiting triggers). "rc" (removed, its
  # configuration kept) and "un" are not installed.
  awk -F'\t' 'substr($1,2,1) ~ /[iHUFWt]/' "$new.lock" >"$new.check"
  [ -s "$new.check" ] || refuse "dpkg-query listed no installed package; not trusted"
  if grep -v '^[a-zH-Wt][iHUFWt][ RA-Z]\{0,1\}	[a-z0-9][a-z0-9+.-]*\(:[a-z0-9-]\{1,\}\)\{0,1\}	[0-9][A-Za-z0-9.+~:-]*	[a-z0-9-]\{1,\}	[a-z0-9][a-z0-9+.-]*	[0-9][A-Za-z0-9.+~:-]*$' "$new.check" >/dev/null; then
    refuse "dpkg-query printed an unexpected line (an empty source field means a dpkg older than 1.16.2); not trusted"
  fi
  # dpkg writes a native-architecture qualifier on Multi-Arch: same
  # packages (libc6:amd64); apt names those without it. The join key is
  # the name without the native qualifier; a foreign one (libc6:i386)
  # stays.
  native=$(safe dpkg --print-architecture 2>/dev/null | tr -cd 'a-z0-9-') || native=
  [ -n "$native" ] || refuse "dpkg --print-architecture failed; not trusted"
  cut -f2 "$new.check" | sed "s/:$native\$//" | sort -u >"$new.names"
  # Origin: which archive the installed version came
  # from, read from apt's own local lists, with no network. One call for
  # every source apt knows (its release fields: o= origin, a= suite) and
  # one for every installed package (its version table: which sources
  # offer which version). Superseded versions are the hard case: once a
  # newer version is published, the installed one is often listed only
  # under /var/lib/dpkg/status. See origins() below.
  if command -v apt-cache >/dev/null 2>&1; then
    safe apt-cache policy >"$new.polg" 2>"$new.err" || refuse "apt-cache policy failed.$(detail apt-cache "$new.err")"
    safe xargs apt-cache policy <"$new.names" >"$new.pol" 2>"$new.err" || refuse "apt-cache policy failed.$(detail apt-cache "$new.err")"
  else
    : >"$new.polg"; : >"$new.pol"
  fi
  distro_o=Ubuntu
  [ "$id" = debian ] && distro_o=Debian
  awk -v distro="$distro_o" -v native="$native" -f /dev/stdin "$new.polg" "$new.pol" >"$new.orig" <<'AWK'
# First file: apt-cache policy, the source list. A source line is
# " PRIO URI SUITE[/COMPONENT] [ARCH] Packages", then "release ...,o=X,a=Y,...".
FNR == NR {
  if ($0 ~ /^ *-?[0-9]+ / && $0 !~ /^ *release / ) { key = $0; sub(/^ *-?[0-9]+ /, "", key); next }
  if ($0 ~ /^ +release /) {
    o = ""; a = ""; n = split(substr($0, index($0, "release ") + 8), f, ",")
    for (i = 1; i <= n; i++) { if (f[i] ~ /^o=/) o = substr(f[i], 3); if (f[i] ~ /^a=/) a = substr(f[i], 3) }
    org[key] = o; suite[key] = a
  }
  next
}
# Second file: apt-cache policy PKG..., one block per package.
function cls(key) {
  if (key == "/var/lib/dpkg/status") return "status"
  if (!(key in org)) return "unknown"
  if (org[key] == distro) return (suite[key] ~ /-backports$/ ? "backports" : "distribution")
  if (org[key] == "UbuntuESM" || org[key] == "UbuntuESMApps") return "esm"
  return "other"
}
function flush() {
  if (pkg == "") return
  # A line this parser did not expect inside the package's block: its
  # origin is not trusted.
  if (odd) { print pkg "\t" installed "\tunknown"; pkg = ""; delete inst; anyd = 0; anye = 0; anyx = 0; first = ""; odd = 0; return }
  # The installed version listed by a source: that source decides. The
  # distribution's archive wins over another source offering the same
  # version string.
  r = ""
  if (inst["distribution"]) r = "distribution"
  else if (inst["esm"]) r = "esm"
  else if (inst["backports"]) r = "backports"
  else if (inst["other"]) r = "other"
  else if (inst["unknown"]) r = "unknown"
  else if (anyd + anye > 0 && anyx == 0) r = "infer " (first == "" ? "-" : first)
  else r = "unknown"
  print pkg "\t" installed "\t" r
  pkg = ""; delete inst; anyd = 0; anye = 0; anyx = 0; first = ""
}
# A block starts with "NAME:" (a native-architecture qualifier dropped, as
# for dpkg's names). Inside it: "  Installed:", "  Candidate:", "  Version
# table:", version lines (" *** VERSION PRIO" for the installed one,
# "     VERSION PRIO" otherwise, either possibly followed by "(phased N%)")
# and source lines (eight spaces, then "PRIO SOURCE"). No interval
# expressions: Ubuntu's mawk may not have them.
/^[^ ].*:$/ {
  flush(); pkg = substr($0, 1, length($0) - 1); n = length(native) + 1
  if (native != "" && substr(pkg, length(pkg) - n + 1) == ":" native) pkg = substr(pkg, 1, length(pkg) - n)
  installed = ""; cur = ""; star = 0; odd = 0; next
}
pkg == "" { next }
substr($0, 1, 13) == "  Installed: " { installed = $2; next }
substr($0, 1, 13) == "  Candidate: " || $0 == "  Version table:" { next }
substr($0, 1, 5) == " *** " && NF >= 3 && $3 ~ /^-?[0-9]+$/ { star = 1; cur = $2; next }
substr($0, 1, 5) == "     " && substr($0, 6, 1) != " " && NF >= 2 && $2 ~ /^-?[0-9]+$/ { star = 0; cur = $1; next }
substr($0, 1, 8) == "        " && $1 ~ /^-?[0-9]+$/ && NF >= 2 && cur != "" {
  key = $0; sub(/^ +-?[0-9]+ /, "", key); c = cls(key)
  if (star) inst[c] = 1
  if (c == "distribution") { anyd++; if (first == "") first = cur }
  else if (c == "esm") { anye++; if (first == "") first = cur }
  else if (c != "status") anyx++
  next
}
{ odd = 1 }
END { flush() }
AWK
  # A version listed only by /var/lib/dpkg/status is inferred to be the
  # distribution's (superseded by a newer one) only when every source that
  # offers the package is the distribution's or Ubuntu Pro's and the
  # installed version is older than the newest one they offer. nginx.org's
  # 1.26 beside Ubuntu's 1.18, or a package no source offers, stays "origin
  # unknown". dpkg compares; it reads nothing.
  # The first line keeps the join below from reading an empty origin file
  # as the package list.
  printf '#\tunknown\n' >"$new.err"
  while IFS='	' read -r p v r; do
    case "$r" in
      "infer "*)
        top=${r#infer }
        if [ "$top" != - ] && [ -n "$v" ] && safe dpkg --compare-versions "$v" lt "$top" 2>/dev/null; then
          case "$v" in *esm*) r=esm ;; *) r=distribution ;; esac
          inferred=$((inferred + 1))
        else r=unknown; fi ;;
    esac
    printf '%s\t%s\n' "$p" "$r"
  done <"$new.orig" >"$new.err"
  mv "$new.err" "$new.orig"
  host_rk=$(safe uname -r 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9.+~_-' | cut -c1-96 || true)
  case "$host_rk" in [0-9]*) ;; *) host_rk= ;; esac
  host_rr=false
  [ -f "${PK_REBOOT_FILE:-/var/run/reboot-required}" ] && host_rr=true
  # Local-only apt candidate & manual-root hints (for --review only; never sent to Inbound).
  cand_count=0
  manual_roots=
  if [ -s "$new.pol" ]; then
    awk -v native="$native" '
      /^[^ ].*:$/ {
        if (pkg != "" && inst != "" && cand != "" && cand != "(none)" && inst != cand) print pkg
        pkg = substr($0, 1, length($0) - 1)
        n = length(native) + 1
        if (native != "" && substr(pkg, length(pkg) - n + 1) == ":" native) pkg = substr(pkg, 1, length(pkg) - n)
        inst = ""; cand = ""; next
      }
      substr($0, 1, 13) == "  Installed: " { inst = $2; next }
      substr($0, 1, 13) == "  Candidate: " { cand = $2; next }
      END { if (pkg != "" && inst != "" && cand != "" && cand != "(none)" && inst != cand) print pkg }
    ' "$new.pol" | sort -u >"$new.cand"
    cand_count=$(wc -l <"$new.cand" | tr -d ' ')
    if [ "$cand_count" -gt 0 ] && command -v apt-mark >/dev/null 2>&1; then
      safe apt-mark showmanual 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9.+:\n-' | sort -u >"$new.man" || : >"$new.man"
      if [ -s "$new.man" ]; then
        manual_roots=$(awk 'FNR == NR { m[$1] = 1; next } ($1 in m) { print $1 }' "$new.man" "$new.cand" | head -8 | tr '\n' ',' | sed 's/,$//')
      fi
    fi
  fi
  { printf '{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":{"components":[{"type":"application","name":"patchkeep-inventory.sh --stack host"}]},'
    printf '"properties":[{"name":"patchkeep:host:system","value":"%s %s"}' "$id" "$vid"
    [ -n "$host_rk" ] && printf ',{"name":"patchkeep:host:running_kernel","value":"%s"}' "$host_rk"
    printf ',{"name":"patchkeep:host:reboot_required","value":"%s"}' "$host_rr"
    [ "$cand_count" -gt 0 ] && printf ',{"name":"patchkeep:host:candidate_updates","value":"%s"}' "$cand_count"
    [ -n "$manual_roots" ] && printf ',{"name":"patchkeep:host:manual_roots","value":"%s"}' "$manual_roots"
    printf ']},"components":['
    awk -F'\t' -v id="$id" -v vid="$vid" -v native="$native" '
      function pct(s) { gsub(/%/, "%25", s); gsub(/:/, "%3A", s); gsub(/\+/, "%2B", s); gsub(/@/, "%40", s); return s }
      FNR == NR { o[$1] = $2; next }
      { bin = $2; sub(/:.*/, "", bin); k = $2; if (k == bin ":" native) k = bin; origin = (k in o) ? o[k] : "unknown"
        printf "%s{\"type\":\"library\",\"name\":\"%s\",\"version\":\"%s\",\"purl\":\"pkg:deb/%s/%s@%s?arch=%s&distro=%s-%s&upstream=%s%%40%s\",\"properties\":[{\"name\":\"patchkeep:deb:origin\",\"value\":\"%s\"}]}", \
          (n++ ? "," : ""), bin, $3, id, bin, pct($3), $4, id, vid, pct($5), pct($6), origin }' "$new.orig" "$new.check"
    printf ']}\n'; } >"$new"
  total=$(wc -l <"$new.check" | tr -d ' ')
  for k in distribution esm other backports unknown; do
    eval "n_$k=\$(grep -v '^#' \"\$new.orig\" | cut -f2 | grep -cx $k || true)"
  done
  mode="$id $vid: $total installed packages read with dpkg-query; origin from apt's local lists: $n_distribution from the $distro_o archive ($inferred of them superseded versions inferred), $n_esm from Ubuntu Pro, $n_other from another publisher, $n_backports from backports, $n_unknown of unknown origin"
}

# --- python: uv.lock and pinned requirements.txt (offline, stdlib) ------
# Runs python3 -I (Python 3.8+ stdlib only; no tomllib, no network, no
# uv/pip execution). Atomic temp-file write + JSON validation before move.
python_extract() {
  safe python3 -I - "$1" "$2" "$3" <<'PY'
import json
import os
import re
import sys
import urllib.parse

PUBLIC_PYPI_HOSTS = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")
PEP508_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
PEP440_CONCRETE_RE = re.compile(
    r"^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
    r"(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?"
    r"(?:\+[A-Za-z0-9._-]+)?$",
    re.IGNORECASE,
)
LOCAL_VER_CHARS_RE = re.compile(r"^[A-Za-z0-9._+~!-]{1,128}$")
HASH_RE = re.compile(r"^[a-z0-9_]+:[A-Fa-f0-9]+$")


class ExtractError(Exception):
    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind
        self.msg = msg


def norm_pypi_name(name):
    return re.sub(r"[-_.]+", "-", name.lower())


def pct(s):
    return urllib.parse.quote(s, safe="")


def is_public_pypi_url(raw):
    try:
        u = urllib.parse.urlsplit(raw)
    except Exception:
        return False
    if u.scheme.lower() != "https" or u.username is not None or u.password is not None:
        return False
    host = (u.hostname or "").lower()
    return host in PUBLIC_PYPI_HOSTS


def redact_for_error(raw):
    s = re.sub(r"([A-Za-z0-9+.-]+://)[^/?#\s]+@", r"\1<redacted>@", str(raw))
    s = re.sub(r"([A-Za-z0-9+.-]+://[^\s?#]*)[?#]\S*", r"\1", s)
    return s


def confine_to_repo(repo_real, cand_path, label):
    cand_real = os.path.realpath(cand_path)
    try:
        common = os.path.commonpath([repo_real, cand_real])
    except ValueError:
        raise ExtractError("ESCAPE", "%s is outside repository" % label)
    if common != repo_real:
        raise ExtractError("ESCAPE", "%s escapes repository" % label)
    return cand_real


def sanitize_url(raw):
    try:
        prefix = ""
        rest = raw
        m = re.match(r"^([A-Za-z0-9+.-]+)\+([A-Za-z0-9+.-]+://.*)$", raw)
        if m:
            prefix = m.group(1) + "+"
            rest = m.group(2)
        u = urllib.parse.urlsplit(rest)
        if not u.scheme:
            raise ValueError("missing URL scheme")
        host = u.hostname or ""
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        port = u.port
        if u.username is not None or u.password is not None or "@" in u.netloc:
            netloc = host if port is None else "%s:%d" % (host, port)
        else:
            netloc = u.netloc
        rest = urllib.parse.urlunsplit((u.scheme, netloc, u.path, "", ""))
        return prefix + rest
    except Exception:
        raise ExtractError("MALFORMED", "malformed URL %r" % redact_for_error(raw))


class TomlParser:
    def __init__(self, text):
        self.s = text.replace("\r\n", "\n").replace("\r", "\n")
        self.n = len(self.s)
        self.i = 0

    def err(self, msg):
        line = self.s.count("\n", 0, self.i) + 1
        return ExtractError("MALFORMED", "line %d: %s" % (line, msg))

    def skip_ws_only(self):
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def skip_ws_nl_comments(self):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\n":
                self.i += 1
            elif c == "#":
                while self.i < self.n and self.s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def skip_line_end(self):
        self.skip_ws_only()
        if self.i < self.n and self.s[self.i] == "#":
            while self.i < self.n and self.s[self.i] != "\n":
                self.i += 1
        if self.i < self.n:
            if self.s[self.i] != "\n":
                raise self.err("unexpected trailing token %r" % self.s[self.i])
            self.i += 1

    def parse_basic_str(self, multiline=False):
        if multiline:
            self.i += 3
            if self.i < self.n and self.s[self.i] == "\n":
                self.i += 1
            out = []
            while self.i < self.n:
                if self.s.startswith('"""', self.i):
                    qcount = 0
                    while self.i + qcount < self.n and self.s[self.i + qcount] == '"' and qcount < 5:
                        qcount += 1
                    if qcount >= 3:
                        out.append('"' * (qcount - 3))
                        self.i += qcount
                        return "".join(out)
                c = self.s[self.i]
                if c == "\\":
                    self.i += 1
                    if self.i >= self.n:
                        raise self.err("unterminated escape in multiline string")
                    nxt = self.s[self.i]
                    if nxt in " \t\n":
                        j = self.i
                        saw_nl = False
                        while j < self.n and self.s[j] in " \t\n":
                            if self.s[j] == "\n":
                                saw_nl = True
                            j += 1
                        if saw_nl:
                            self.i = j
                            continue
                    self.i -= 1
                    out.append(self._parse_escape())
                else:
                    out.append(c)
                    self.i += 1
            raise self.err("unterminated multiline string")
        self.i += 1
        out = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\n":
                raise self.err("newline inside basic string")
            if c == "\\":
                out.append(self._parse_escape())
            else:
                out.append(c)
                self.i += 1
        raise self.err("unterminated string")

    def _parse_escape(self):
        self.i += 1
        if self.i >= self.n:
            raise self.err("unterminated escape")
        c = self.s[self.i]
        self.i += 1
        esc = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        if c in esc:
            return esc[c]
        if c == "u":
            hx = self.s[self.i:self.i + 4]
            if len(hx) != 4 or not re.match(r"^[0-9A-Fa-f]{4}$", hx):
                raise self.err("invalid \\u escape")
            self.i += 4
            return chr(int(hx, 16))
        if c == "U":
            hx = self.s[self.i:self.i + 8]
            if len(hx) != 8 or not re.match(r"^[0-9A-Fa-f]{8}$", hx):
                raise self.err("invalid \\U escape")
            self.i += 8
            return chr(int(hx, 16))
        raise self.err("invalid escape \\%s" % c)

    def parse_literal_str(self, multiline=False):
        if multiline:
            self.i += 3
            if self.i < self.n and self.s[self.i] == "\n":
                self.i += 1
            start = self.i
            while self.i < self.n:
                if self.s.startswith("'''", self.i):
                    qcount = 0
                    while self.i + qcount < self.n and self.s[self.i + qcount] == "'" and qcount < 5:
                        qcount += 1
                    if qcount >= 3:
                        val = self.s[start:self.i] + ("'" * (qcount - 3))
                        self.i += qcount
                        return val
                self.i += 1
            raise self.err("unterminated multiline literal string")
        self.i += 1
        start = self.i
        while self.i < self.n:
            c = self.s[self.i]
            if c == "'":
                val = self.s[start:self.i]
                self.i += 1
                return val
            if c == "\n":
                raise self.err("newline inside literal string")
            self.i += 1
        raise self.err("unterminated literal string")

    def parse_key_part(self):
        self.skip_ws_only()
        if self.i >= self.n:
            raise self.err("expected key")
        c = self.s[self.i]
        if c == '"':
            if self.s.startswith('"""', self.i):
                raise self.err("multiline string not allowed as key")
            return self.parse_basic_str(False)
        if c == "'":
            if self.s.startswith("'''", self.i):
                raise self.err("multiline literal string not allowed as key")
            return self.parse_literal_str(False)
        start = self.i
        while self.i < self.n and (self.s[self.i].isalnum() or self.s[self.i] in "_-"):
            self.i += 1
        if self.i == start:
            raise self.err("invalid key character %r" % self.s[self.i])
        return self.s[start:self.i]

    def parse_key_path(self):
        parts = [self.parse_key_part()]
        while True:
            self.skip_ws_only()
            if self.i < self.n and self.s[self.i] == ".":
                self.i += 1
                parts.append(self.parse_key_part())
            else:
                break
        return parts

    def parse_value(self):
        self.skip_ws_only()
        if self.i >= self.n:
            raise self.err("expected value")
        c = self.s[self.i]
        if self.s.startswith('"""', self.i):
            return self.parse_basic_str(True)
        if c == '"':
            return self.parse_basic_str(False)
        if self.s.startswith("'''", self.i):
            return self.parse_literal_str(True)
        if c == "'":
            return self.parse_literal_str(False)
        if c == "[":
            return self.parse_array()
        if c == "{":
            return self.parse_inline_table()
        start = self.i
        while self.i < self.n and self.s[self.i] not in " \t\n#,]}":
            self.i += 1
        tok = self.s[start:self.i]
        if not tok:
            raise self.err("expected value")
        if tok == "true":
            return True
        if tok == "false":
            return False
        if re.match(r"^[+-]?(?:0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*)$", tok):
            if "__" in tok or tok.endswith("_"):
                raise self.err("invalid integer %r" % tok)
            if tok.startswith(("0x", "+0x", "-0x")):
                return int(tok.replace("_", ""), 16)
            if tok.startswith(("0o", "+0o", "-0o")):
                return int(tok.replace("_", ""), 8)
            if tok.startswith(("0b", "+0b", "-0b")):
                return int(tok.replace("_", ""), 2)
            return int(tok.replace("_", ""), 10)
        if re.match(r"^[+-]?(?:inf|nan|(?:[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9][0-9_]*)?))$", tok):
            if "__" in tok or tok.endswith("_"):
                raise self.err("invalid float %r" % tok)
            return float(tok.replace("_", ""))
        if re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}", tok) or re.match(r"^[0-9]{2}:[0-9]{2}:[0-9]{2}", tok):
            if self.i < self.n and self.s[self.i] == " ":
                j = self.i + 1
                if re.match(r"^[0-9]{2}:[0-9]{2}:[0-9]{2}\S*", self.s[j:]):
                    while j < self.n and self.s[j] not in " \t\n#,]}":
                        j += 1
                    tok = self.s[start:j]
                    self.i = j
            return tok
        raise self.err("invalid TOML token %r" % tok)

    def parse_array(self):
        self.i += 1
        arr = []
        while True:
            self.skip_ws_nl_comments()
            if self.i >= self.n:
                raise self.err("unterminated array")
            if self.s[self.i] == "]":
                self.i += 1
                return arr
            arr.append(self.parse_value())
            self.skip_ws_nl_comments()
            if self.i >= self.n:
                raise self.err("unterminated array")
            if self.s[self.i] == ",":
                self.i += 1
            elif self.s[self.i] != "]":
                raise self.err("expected ',' or ']' in array")

    def parse_inline_table(self):
        self.i += 1
        tbl = {}
        first = True
        while True:
            self.skip_ws_only()
            if self.i >= self.n:
                raise self.err("unterminated inline table")
            if self.s[self.i] == "}":
                self.i += 1
                return tbl
            if not first:
                if self.s[self.i] != ",":
                    raise self.err("expected ',' or '}' in inline table")
                self.i += 1
                self.skip_ws_only()
                if self.i < self.n and self.s[self.i] == "}":
                    raise self.err("trailing comma in inline table")
            first = False
            path = self.parse_key_path()
            self.skip_ws_only()
            if self.i >= self.n or self.s[self.i] != "=":
                raise self.err("expected '=' in inline table")
            self.i += 1
            val = self.parse_value()
            self._assign(tbl, path, val)

    def _assign(self, target, path, val):
        cur = target
        for p in path[:-1]:
            if p not in cur:
                cur[p] = {}
            elif not isinstance(cur[p], dict):
                raise self.err("key %r is not a table" % p)
            cur = cur[p]
        last = path[-1]
        if last in cur:
            raise self.err("duplicate key %r" % last)
        cur[last] = val

    def parse(self):
        root = {}
        cur = root
        explicit_tables = set()
        array_tables = set()
        while True:
            self.skip_ws_nl_comments()
            if self.i >= self.n:
                break
            if self.s[self.i] == "[":
                is_array = self.s.startswith("[[", self.i)
                self.i += 2 if is_array else 1
                path = self.parse_key_path()
                self.skip_ws_only()
                if is_array:
                    if not self.s.startswith("]]", self.i):
                        raise self.err("expected ']]'")
                    self.i += 2
                else:
                    if self.i >= self.n or self.s[self.i] != "]":
                        raise self.err("expected ']'")
                    self.i += 1
                self.skip_line_end()
                node = root
                prefix = ()
                for p in path[:-1]:
                    prefix = prefix + (p,)
                    if p not in node:
                        node[p] = {}
                    nxt = node[p]
                    if isinstance(nxt, list):
                        if not nxt:
                            raise self.err("empty array of tables %r" % p)
                        node = nxt[-1]
                    elif isinstance(nxt, dict):
                        node = nxt
                    else:
                        raise self.err("key %r conflicts with table" % p)
                last = path[-1]
                key = (id(node), last)
                if is_array:
                    if key in explicit_tables:
                        raise self.err("cannot redefine table as array of tables")
                    if last not in node:
                        node[last] = []
                    elif not isinstance(node[last], list):
                        raise self.err("key %r is not an array of tables" % last)
                    array_tables.add(key)
                    new_tbl = {}
                    node[last].append(new_tbl)
                    cur = new_tbl
                else:
                    if key in array_tables:
                        raise self.err("cannot redefine array of tables as table")
                    if last in node:
                        if not isinstance(node[last], dict):
                            raise self.err("key %r conflicts with table" % last)
                        if key in explicit_tables:
                            raise self.err("duplicate table [%s]" % ".".join(path))
                    else:
                        node[last] = {}
                    explicit_tables.add(key)
                    cur = node[last]
            else:
                path = self.parse_key_path()
                self.skip_ws_only()
                if self.i >= self.n or self.s[self.i] != "=":
                    raise self.err("expected '=' after key")
                self.i += 1
                val = self.parse_value()
                self.skip_line_end()
                self._assign(cur, path, val)
        return root


def check_artifact_urls(pkg):
    urls = []
    sdist = pkg.get("sdist")
    if isinstance(sdist, dict) and isinstance(sdist.get("url"), str):
        urls.append(sdist["url"])
    wheels = pkg.get("wheels")
    if isinstance(wheels, list):
        for w in wheels:
            if isinstance(w, dict) and isinstance(w.get("url"), str):
                urls.append(w["url"])
    for u in urls:
        if not is_public_pypi_url(u):
            return sanitize_url(u)
    return None


def make_cdx_component(name, version="", purl="", ext_refs=None, comp_type="library"):
    c = {"type": comp_type, "name": name}
    if version:
        c["version"] = version
    if purl:
        c["purl"] = purl
    if ext_refs:
        c["externalReferences"] = ext_refs
    return c


def norm_uv_source(src, owner_label):
    if not isinstance(src, dict) or not src:
        raise ExtractError("MALFORMED", "uv.lock %s missing required source" % owner_label)
    for kind in ("virtual", "editable", "directory", "path"):
        if kind in src:
            val = src[kind]
            if not isinstance(val, str) or not val:
                raise ExtractError("MALFORMED", "uv.lock %s has invalid %s source" % (owner_label, kind))
            return (kind, os.path.normpath(val))
    for kind in ("registry", "git", "url"):
        if kind in src:
            val = src[kind]
            if not isinstance(val, str) or not val:
                raise ExtractError("MALFORMED", "uv.lock %s has invalid %s source" % (owner_label, kind))
            surl = sanitize_url(val)
            prefix = ""
            rest = surl
            m = re.match(r"^([A-Za-z0-9+.-]+)\+([A-Za-z0-9+.-]+://.*)$", surl)
            if m:
                prefix = m.group(1).lower() + "+"
                rest = m.group(2)
            u = urllib.parse.urlsplit(rest)
            host = (u.hostname or "").lower()
            if ":" in host and not host.startswith("["):
                host = "[" + host + "]"
            netloc = host if u.port is None else "%s:%d" % (host, u.port)
            path = u.path.rstrip("/") if kind == "registry" else u.path
            norm_u = prefix + urllib.parse.urlunsplit((u.scheme.lower(), netloc, path, "", ""))
            if kind == "git":
                raw_rest = val
                m_raw = re.match(r"^([A-Za-z0-9+.-]+)\+([A-Za-z0-9+.-]+://.*)$", val)
                if m_raw:
                    raw_rest = m_raw.group(2)
                u_raw = urllib.parse.urlsplit(raw_rest)
                frag = u_raw.fragment.strip()
                commit = frag.lower() if re.match(r"^[0-9A-Fa-f]{7,64}$", frag) else frag
                git_ref_items = []
                subdir = ""
                for qk, qv in urllib.parse.parse_qsl(u_raw.query, keep_blank_values=True):
                    qkl = qk.lower()
                    if qkl in ("rev", "tag", "branch"):
                        git_ref_items.append(
                            (qkl, qv.lower() if (qkl == "rev" and re.match(r"^[0-9A-Fa-f]{7,64}$", qv)) else qv)
                        )
                    elif qkl == "subdirectory" and qv:
                        subdir = os.path.normpath(qv)
                return (kind, norm_u, commit, tuple(sorted(git_ref_items)), subdir)
            return (kind, norm_u)
    raise ExtractError("MALFORMED", "uv.lock %s has unsupported source" % owner_label)


def parse_uv_lock(repo_dir):
    repo_real = os.path.realpath(repo_dir)
    path = confine_to_repo(repo_real, os.path.join(repo_real, "uv.lock"), "uv.lock")
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            text = f.read()
    except UnicodeDecodeError:
        raise ExtractError("MALFORMED", "uv.lock is not valid UTF-8")
    except OSError as e:
        raise ExtractError("MALFORMED", "cannot read uv.lock: %s" % e)
    if not text.strip():
        raise ExtractError("MALFORMED", "uv.lock is empty")

    doc = TomlParser(text).parse()
    ver = doc.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool):
        raise ExtractError("MALFORMED", "uv.lock missing integer 'version'")
    pkgs = doc.get("package")
    if pkgs is None:
        pkgs = []
    if not isinstance(pkgs, list):
        raise ExtractError("MALFORMED", "uv.lock 'package' must be an array of tables")

    subject = None
    components = []
    seen = set()
    present_pkgs = set()
    declared_refs = []

    def collect_dep_list(dep_list, ctx_label):
        if not isinstance(dep_list, list):
            raise ExtractError("MALFORMED", "uv.lock %s must be an array" % ctx_label)
        for dep in dep_list:
            if isinstance(dep, str):
                if not dep or not PEP508_NAME_RE.match(dep):
                    raise ExtractError("MALFORMED", "uv.lock %s entry missing valid name" % ctx_label)
                declared_refs.append((dep, None, None, ctx_label))
                continue
            if not isinstance(dep, dict):
                raise ExtractError("MALFORMED", "uv.lock %s entry is not a table" % ctx_label)
            dname = dep.get("name")
            if not isinstance(dname, str) or not dname or not PEP508_NAME_RE.match(dname):
                raise ExtractError("MALFORMED", "uv.lock %s entry missing valid name" % ctx_label)
            dver = None
            if "version" in dep and dep["version"] is not None:
                dver = dep["version"]
                if not isinstance(dver, str) or not dver or not LOCAL_VER_CHARS_RE.match(dver):
                    raise ExtractError("MALFORMED", "uv.lock %s entry %r has invalid version" % (ctx_label, dname))
            dsrc = None
            if "source" in dep and dep["source"] is not None:
                dsrc = norm_uv_source(dep["source"], "%s entry %r" % (ctx_label, dname))
            declared_refs.append((dname, dver, dsrc, ctx_label))

    manifest = doc.get("manifest")
    if manifest is not None:
        if not isinstance(manifest, dict):
            raise ExtractError("MALFORMED", "uv.lock 'manifest' must be a table")
        members = manifest.get("members")
        if members is not None:
            if not isinstance(members, list):
                raise ExtractError("MALFORMED", "uv.lock 'manifest.members' must be an array")
            for mem in members:
                if not isinstance(mem, str) or not mem or not PEP508_NAME_RE.match(mem):
                    raise ExtractError("MALFORMED", "uv.lock 'manifest.members' has invalid name")
                declared_refs.append((mem, None, None, "manifest.members"))

    for idx, pkg in enumerate(pkgs):
        if not isinstance(pkg, dict):
            raise ExtractError("MALFORMED", "uv.lock package #%d is not a table" % (idx + 1))
        raw_name = pkg.get("name")
        if not isinstance(raw_name, str) or not raw_name or not PEP508_NAME_RE.match(raw_name):
            raise ExtractError("MALFORMED", "uv.lock package #%d missing valid name" % (idx + 1))
        name = norm_pypi_name(raw_name)
        if "dependencies" in pkg:
            collect_dep_list(pkg["dependencies"], "package %r dependencies" % raw_name)
        for grp_field in ("optional-dependencies", "dev-dependencies"):
            if grp_field in pkg:
                grp_map = pkg[grp_field]
                if not isinstance(grp_map, dict):
                    raise ExtractError("MALFORMED", "uv.lock package %r %s must be a table" % (raw_name, grp_field))
                for gname, glist in grp_map.items():
                    collect_dep_list(glist, "package %r %s.%s" % (raw_name, grp_field, gname))
        src = pkg.get("source")
        norm_src = norm_uv_source(src, "package %r" % raw_name)

        if "virtual" in src:
            vpath = src["virtual"]
            pver = pkg.get("version", "")
            if pver is None:
                pver = ""
            if not isinstance(pver, str):
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid version" % raw_name)
            if pver and not LOCAL_VER_CHARS_RE.match(pver):
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid version %r" % (raw_name, pver))
            present_pkgs.add((name, pver or None, norm_src))
            purl = "pkg:pypi/%s@%s" % (pct(name), pct(pver)) if pver else "pkg:pypi/%s" % pct(name)
            if vpath == "." and subject is None:
                subject = make_cdx_component(name, pver, purl, comp_type="application")
            else:
                ext = [{"type": "distribution", "url": "file://" + urllib.parse.quote(vpath)}]
                key = ("local", name, pver, vpath)
                if key not in seen:
                    seen.add(key)
                    components.append(make_cdx_component(name, pver, purl, ext))
            continue

        pver = pkg.get("version")
        if not isinstance(pver, str) or not pver or not LOCAL_VER_CHARS_RE.match(pver):
            raise ExtractError("MALFORMED", "uv.lock package %r missing valid version" % raw_name)
        present_pkgs.add((name, pver, norm_src))

        if any(k in src for k in ("editable", "directory", "path")):
            lpath = None
            for k in ("editable", "directory", "path"):
                if k in src:
                    lpath = src[k]
                    break
            if not isinstance(lpath, str) or not lpath:
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid local path source" % raw_name)
            purl = "pkg:pypi/%s@%s" % (pct(name), pct(pver))
            if lpath == "." and subject is None:
                subject = make_cdx_component(name, pver, purl, comp_type="application")
            else:
                ext = [{"type": "distribution", "url": "file://" + urllib.parse.quote(lpath)}]
                key = ("local", name, pver, lpath)
                if key not in seen:
                    seen.add(key)
                    components.append(make_cdx_component(name, pver, purl, ext))
        elif "registry" in src:
            reg = src["registry"]
            if not isinstance(reg, str) or not reg:
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid registry source" % raw_name)
            non_pypi = None if is_public_pypi_url(reg) else sanitize_url(reg)
            if non_pypi is None:
                non_pypi = check_artifact_urls(pkg)
            purl = "pkg:pypi/%s@%s" % (pct(name), pct(pver))
            if non_pypi is not None:
                ext = [{"type": "distribution", "url": non_pypi}]
                key = ("reg", name, pver, non_pypi)
                if key not in seen:
                    seen.add(key)
                    components.append(make_cdx_component(name, pver, purl, ext))
            else:
                key = ("pypi", name, pver, "")
                if key not in seen:
                    seen.add(key)
                    components.append(make_cdx_component(name, pver, purl))
        elif "git" in src:
            git_url = src["git"]
            if not isinstance(git_url, str) or not git_url:
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid git source" % raw_name)
            surl = sanitize_url(git_url)
            purl = "pkg:pypi/%s@%s?vcs_url=%s" % (pct(name), pct(pver), pct(surl))
            ext = [{"type": "vcs", "url": surl}, {"type": "distribution", "url": surl}]
            key = ("git", name, pver, surl)
            if key not in seen:
                seen.add(key)
                components.append(make_cdx_component(name, pver, purl, ext))
        elif "url" in src:
            durl = src["url"]
            if not isinstance(durl, str) or not durl:
                raise ExtractError("MALFORMED", "uv.lock package %r has invalid url source" % raw_name)
            surl = sanitize_url(durl)
            purl = "pkg:pypi/%s@%s?download_url=%s" % (pct(name), pct(pver), pct(surl))
            ext = [{"type": "distribution", "url": surl}]
            key = ("url", name, pver, surl)
            if key not in seen:
                seen.add(key)
                components.append(make_cdx_component(name, pver, purl, ext))
        else:
            raise ExtractError("MALFORMED", "uv.lock package %r has unsupported source" % raw_name)

    for ref_name, ref_ver, ref_src, ref_ctx in declared_refs:
        rn = norm_pypi_name(ref_name)
        matched = any(
            pname == rn
            and (ref_ver is None or pver == ref_ver)
            and (ref_src is None or psrc == ref_src)
            for pname, pver, psrc in present_pkgs
        )
        if not matched:
            raise ExtractError(
                "MALFORMED",
                "uv.lock %s references %r which has no [[package]] record matching declared version/source"
                % (ref_ctx, ref_name),
            )

    return subject, components


def join_req_lines(text):
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = []
    i = 0
    while i < len(raw_lines):
        start_no = i + 1
        line = raw_lines[i]
        if line.lstrip().startswith("#"):
            i += 1
            continue
        buf = line
        while buf.endswith("\\") and not buf.endswith("\\\\") and i + 1 < len(raw_lines):
            i += 1
            nxt = raw_lines[i]
            if nxt.lstrip().startswith("#"):
                buf = buf[:-1]
                break
            buf = buf[:-1] + nxt
        cleaned = re.sub(r"(?:^|\s+)#.*$", "", buf).strip()
        if cleaned:
            out.append((start_no, cleaned))
        i += 1
    return out


def strip_hashes_and_marker(line):
    # Extract --hash tokens and environment marker outside quotes.
    s = line
    # First split outside-quotes --hash tokens
    tokens = []
    cur = []
    quote = None
    i = 0
    while i < len(s):
        c = s[i]
        if quote:
            cur.append(c)
            if c == quote:
                quote = None
        else:
            if c in ("'", '"'):
                quote = c
                cur.append(c)
            elif c in " \t":
                if cur:
                    tokens.append("".join(cur))
                    cur = []
            else:
                cur.append(c)
        i += 1
    if quote is not None:
        raise ExtractError("MALFORMED", "unclosed quote in requirement")
    if cur:
        tokens.append("".join(cur))

    kept = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith("--hash="):
            h = tok[7:]
            if not HASH_RE.match(h):
                raise ExtractError("MALFORMED", "invalid --hash value")
            idx += 1
            continue
        if tok == "--hash":
            if idx + 1 >= len(tokens) or not HASH_RE.match(tokens[idx + 1]):
                raise ExtractError("MALFORMED", "invalid --hash option")
            idx += 2
            continue
        if tok.startswith("-") and kept:
            raise ExtractError("MALFORMED", "unsupported inline option %r" % tok)
        kept.append(tok)
        idx += 1

    joined = " ".join(kept).strip()
    # Split environment marker at first ';' outside quotes.
    quote = None
    for pos, ch in enumerate(joined):
        if quote:
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == ";":
                marker = joined[pos + 1:].strip()
                if not marker:
                    raise ExtractError("MALFORMED", "empty environment marker after ';'")
                return joined[:pos].strip()
    return joined


def extract_egg_name(target):
    if "#" not in target:
        return ""
    frag = target.split("#", 1)[1]
    for part in frag.split("&"):
        if part.startswith("egg="):
            cand = part[4:].strip()
            if "[" in cand:
                cand = cand.split("[", 1)[0].strip()
            if cand and PEP508_NAME_RE.match(cand):
                return norm_pypi_name(cand)
    return ""


def safe_local_or_url_ref(target):
    if "://" in target or re.match(r"^(git|hg|svn|bzr)\+", target):
        return sanitize_url(target)
    return "file://local"


def parse_requirements(repo_dir):
    repo_real = os.path.realpath(repo_dir)
    root_req = confine_to_repo(repo_real, os.path.join(repo_real, "requirements.txt"), "requirements.txt")
    entries = []
    state = {"custom_index": None, "files_seen": 0}

    def resolve_include(inc_path, cur_file):
        if not inc_path:
            raise ExtractError("MALFORMED", "empty -r/--requirement path")
        if "://" in inc_path:
            raise ExtractError("ESCAPE", "URL include is not allowed: %r" % redact_for_error(inc_path))
        if os.path.isabs(inc_path):
            cand = inc_path
        else:
            cand = os.path.join(os.path.dirname(cur_file), inc_path)
        cand_real = confine_to_repo(repo_real, cand, "include path")
        if not os.path.isfile(cand_real):
            raise ExtractError("MALFORMED", "included requirements file not found: %r" % inc_path)
        return cand_real

    def parse_file(fpath, active_stack):
        if fpath in active_stack:
            raise ExtractError("ESCAPE", "include cycle detected")
        state["files_seen"] += 1
        if state["files_seen"] > 128 or len(active_stack) > 32:
            raise ExtractError("ESCAPE", "include depth or file count exceeded")
        try:
            with open(fpath, "r", encoding="utf-8-sig") as f:
                text = f.read()
        except UnicodeDecodeError:
            raise ExtractError("MALFORMED", "requirements file is not valid UTF-8")
        except OSError as e:
            raise ExtractError("MALFORMED", "cannot read requirements file: %s" % e)

        active_stack.add(fpath)
        try:
            for lno, line in join_req_lines(text):
                # Options on their own line
                if line.startswith("-"):
                    parts = line.split(None, 1)
                    flag = parts[0]
                    arg = parts[1].strip() if len(parts) > 1 else ""
                    if flag == "-r" or flag == "--requirement":
                        inc = resolve_include(arg, fpath)
                        parse_file(inc, active_stack)
                        continue
                    if flag.startswith("-r") and len(flag) > 2:
                        inc = resolve_include(flag[2:], fpath)
                        parse_file(inc, active_stack)
                        continue
                    if flag.startswith("--requirement="):
                        inc = resolve_include(flag[14:], fpath)
                        parse_file(inc, active_stack)
                        continue
                    if flag in ("-e", "--editable") or flag.startswith("-e") or flag.startswith("--editable="):
                        if flag in ("-e", "--editable"):
                            target = arg
                        elif flag.startswith("-e"):
                            target = flag[2:] + ((" " + arg) if arg else "")
                        else:
                            target = flag[11:] + ((" " + arg) if arg else "")
                        target = strip_hashes_and_marker(target.strip())
                        if not target:
                            raise ExtractError("MALFORMED", "line %d: empty editable requirement" % lno)
                        egg = extract_egg_name(target)
                        ref = safe_local_or_url_ref(target)
                        entries.append(("held", egg, "", ref, "vcs" if ref.startswith(("git+", "hg+", "svn+", "bzr+")) else "url"))
                        continue
                    if flag in ("-i", "--index-url") or flag.startswith("-i") or flag.startswith("--index-url="):
                        if flag in ("-i", "--index-url"):
                            u = arg
                        elif flag.startswith("-i"):
                            u = flag[2:]
                        else:
                            u = flag[12:]
                        if not u:
                            raise ExtractError("MALFORMED", "line %d: empty index URL" % lno)
                        if not is_public_pypi_url(u) and state["custom_index"] is None:
                            state["custom_index"] = sanitize_url(u)
                        continue
                    if flag == "--extra-index-url" or flag.startswith("--extra-index-url="):
                        u = arg if flag == "--extra-index-url" else flag[18:]
                        if not u:
                            raise ExtractError("MALFORMED", "line %d: empty extra-index-url" % lno)
                        if not is_public_pypi_url(u) and state["custom_index"] is None:
                            state["custom_index"] = sanitize_url(u)
                        continue
                    if flag in ("-f", "--find-links") or flag.startswith("-f") or flag.startswith("--find-links="):
                        if flag in ("-f", "--find-links"):
                            u = arg
                        elif flag.startswith("-f"):
                            u = flag[2:]
                        else:
                            u = flag[13:]
                        if not u:
                            raise ExtractError("MALFORMED", "line %d: empty find-links" % lno)
                        if state["custom_index"] is None:
                            state["custom_index"] = safe_local_or_url_ref(u)
                        continue
                    if flag == "--no-index":
                        if state["custom_index"] is None:
                            state["custom_index"] = "file://no-index"
                        continue
                    if flag in ("--require-hashes", "--pre", "--no-deps", "--prefer-binary", "--use-pep517", "--no-use-pep517", "--compile", "--no-compile"):
                        continue
                    if flag in ("--no-binary", "--only-binary", "--trusted-host", "--platform", "--python-version", "--implementation", "--abi") or flag.startswith(("--no-binary=", "--only-binary=", "--trusted-host=", "--platform=", "--python-version=", "--implementation=", "--abi=")):
                        continue
                    raise ExtractError("MALFORMED", "line %d: unsupported option %r" % (lno, flag))

                try:
                    spec = strip_hashes_and_marker(line)
                except ExtractError as e:
                    raise ExtractError(e.kind, "line %d: %s" % (lno, e.msg))
                if not spec:
                    raise ExtractError("MALFORMED", "line %d: empty requirement" % lno)

                # Bare VCS or URL
                if re.match(r"^(git|hg|svn|bzr)\+\S+$", spec) or re.match(r"^(https?|file)://\S+$", spec):
                    egg = extract_egg_name(spec)
                    ref = sanitize_url(spec)
                    kind = "vcs" if spec.startswith(("git+", "hg+", "svn+", "bzr+")) else "url"
                    entries.append(("held", egg, "", ref, kind))
                    continue

                # Bare local path / wheel / archive
                if (
                    spec.startswith(("./", "../", "/", "~/"))
                    or "/" in spec
                    or "\\" in spec
                    or spec.lower().endswith((".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2"))
                ) and "@" not in spec:
                    if re.search(r"[<>!=~]", spec):
                        raise ExtractError("MALFORMED", "line %d: malformed path or specifier %r" % (lno, redact_for_error(spec)))
                    entries.append(("held", "", "", "file://local", "url"))
                    continue

                # PEP 508 direct URL: name[extras] @ url
                m_url = re.match(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]*)\])?\s*@\s*(\S+)$", spec)
                if m_url:
                    raw_name, extras, target_url = m_url.group(1), m_url.group(2), m_url.group(3)
                    if extras is not None:
                        if not extras.strip() or not all(PEP508_NAME_RE.match(x.strip()) for x in extras.split(",")):
                            raise ExtractError("MALFORMED", "line %d: invalid extras in %r" % (lno, redact_for_error(spec)))
                    ref = safe_local_or_url_ref(target_url)
                    kind = "vcs" if ref.startswith(("git+", "hg+", "svn+", "bzr+")) else "url"
                    entries.append(("held", norm_pypi_name(raw_name), "", ref, kind))
                    continue

                # PEP 508 name + version pin
                m = re.match(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]*)\])?\s*(.*)$", spec)
                if not m:
                    raise ExtractError("MALFORMED", "line %d: unparseable requirement %r" % (lno, redact_for_error(spec)))
                raw_name, extras, constraint = m.group(1), m.group(2), m.group(3).strip()
                if extras is not None:
                    if not extras.strip() or not all(PEP508_NAME_RE.match(x.strip()) for x in extras.split(",")):
                        raise ExtractError("MALFORMED", "line %d: invalid extras in %r" % (lno, redact_for_error(spec)))
                if not constraint:
                    raise ExtractError("UNPINNED", "line %d: unversioned package %r" % (lno, raw_name))
                if "," in constraint:
                    raise ExtractError("UNPINNED", "line %d: version range %r is not an exact pin" % (lno, redact_for_error(spec)))
                cm = re.match(r"^(===|==|~=|[<>!]=|[<>])\s*(.+)$", constraint)
                if not cm:
                    raise ExtractError("MALFORMED", "line %d: invalid version specifier in %r" % (lno, redact_for_error(spec)))
                op, ver = cm.group(1), cm.group(2).strip()
                if op not in ("==", "==="):
                    raise ExtractError("UNPINNED", "line %d: unpinned specifier %r" % (lno, redact_for_error(spec)))
                if "*" in ver:
                    raise ExtractError("UNPINNED", "line %d: wildcard pin %r is not concrete" % (lno, redact_for_error(spec)))
                if not PEP440_CONCRETE_RE.match(ver):
                    if op == "===" and LOCAL_VER_CHARS_RE.match(ver):
                        pass
                    else:
                        raise ExtractError("MALFORMED", "line %d: invalid version %r" % (lno, redact_for_error(spec)))
                entries.append(("pin", norm_pypi_name(raw_name), ver, "", "pypi"))
        finally:
            active_stack.remove(fpath)

    parse_file(root_req, set())

    components = []
    seen = set()
    custom_idx = state["custom_index"]
    for kind, name, ver, ref, ref_kind in entries:
        if kind == "held":
            if name:
                qkey = "vcs_url" if ref_kind == "vcs" else "download_url"
                purl = "pkg:pypi/%s?%s=%s" % (pct(name), qkey, pct(ref))
                ext = [{"type": "distribution", "url": ref}]
                if ref_kind == "vcs":
                    ext.insert(0, {"type": "vcs", "url": ref})
                k = ("held", name, purl, ref)
                if k not in seen:
                    seen.add(k)
                    components.append(make_cdx_component(name, "", purl, ext))
            else:
                # Unnamed local path/archive: no purl so project.go counts in omitted_count without leaking paths.
                ext = [{"type": "distribution", "url": ref}]
                components.append(make_cdx_component("local-python-dep", "", "", ext))
        else:
            purl = "pkg:pypi/%s@%s" % (pct(name), pct(ver))
            if custom_idx is not None:
                ext = [{"type": "distribution", "url": custom_idx}]
                k = ("reg", name, ver, custom_idx)
                if k not in seen:
                    seen.add(k)
                    components.append(make_cdx_component(name, ver, purl, ext))
            else:
                k = ("pypi", name, ver, "")
                if k not in seen:
                    seen.add(k)
                    components.append(make_cdx_component(name, ver, purl))
    return None, components


def main():
    if len(sys.argv) != 4:
        sys.stderr.write("MALFORMED: internal argument error\n")
        return 2
    repo_dir, out_path, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        if mode == "uv.lock":
            subject, components = parse_uv_lock(repo_dir)
        elif mode == "requirements.txt":
            subject, components = parse_requirements(repo_dir)
        else:
            raise ExtractError("MALFORMED", "unknown Python input mode")

        meta = {
            "tools": {
                "components": [
                    {"type": "application", "name": "patchkeep-inventory.sh --stack python"}
                ]
            }
        }
        if subject is not None:
            meta["component"] = subject

        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": meta,
            "components": components,
        }
        encoded = json.dumps(doc, separators=(",", ":"))
        parsed = json.loads(encoded)
        if parsed.get("bomFormat") != "CycloneDX" or not isinstance(parsed.get("components"), list):
            raise ExtractError("MALFORMED", "generated CycloneDX JSON failed validation")

        tmp_path = out_path + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(encoded + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, out_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        sys.stdout.write("%d\n" % len(components))
        return 0
    except ExtractError as e:
        sys.stderr.write("%s: %s\n" % (e.kind, redact_for_error(e.msg)))
        return 1
    except Exception as e:
        sys.stderr.write("MALFORMED: %s\n" % redact_for_error(e))
        return 1


sys.exit(main())
PY
}

case "$stack" in
  npm) step "Reading the lockfile" "offline, nothing installed"; spin "npm sbom" ;;
  yarn) step "Reading yarn.lock" "offline, nothing installed"; spin "reading yarn.lock" ;;
  go-modules) step "Listing the Go modules" "offline, nothing downloaded"; spin "go list" ;;
  python) step "Reading the Python dependencies" "offline, nothing installed"; spin "reading Python dependencies" ;;
  sbom) step "Reading your SBOM" "as you generated it" ;;
  host) step "Reading the installed packages" "the package database, read-only"; spin "reading the package list" ;;
  go-binary) step "Reading the binary" "its build information, nothing run" ;;
esac
mode="dev dependencies omitted"
[ "$stack" != go-binary ] || mode="build information of the binary"
case "$stack" in
  npm)
    lockfile="$repo/package-lock.json"
    [ -f "$repo/npm-shrinkwrap.json" ] && lockfile="$repo/npm-shrinkwrap.json"
    if [ ! -f "$lockfile" ]; then
      case "$found" in
        *pnpm*|*yarn*) refuse "no package-lock.json or npm-shrinkwrap.json in $repo; it has a$(say "$found" | sed 's/ go-modules//; s/ npm//; s/ pnpm/ pnpm-lock.yaml/; s/ yarn/ yarn.lock/'), which npm cannot read. Use --stack pnpm or --stack yarn for what to do instead" ;;
      esac
      refuse "no package-lock.json or npm-shrinkwrap.json in $repo. Run 'npm install --package-lock-only' yourself (it may contact your registry), review the lockfile, then run this again"
    fi
    require_readable_file "$lockfile"
    lv=$(tr -d '\n' <"$lockfile" | sed -n 's/.*"lockfileVersion"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')
    [ "${lv:-0}" -ge 2 ] 2>/dev/null || refuse "lockfile version ${lv:-unknown} predates npm 7; regenerate it yourself with npm 7 or newer"
    if npm_has_sbom; then
      stand_in=0
      npm_copy
      npm_fallback=0
      if ! npm_sbom --omit dev; then
        if npm_try_optional_fallback; then
          npm_fallback=1
        else
          npm_refuse "npm sbom failed; the lockfile may not match package.json. Run npm install yourself, review the change, then run this again."
        fi
      fi
      if [ "$npm_fallback" = 0 ]; then
        safe node -e "$npm_check" "$lockfile" "$new" >"$new.check" || refuse "could not cross-check the SBOM against the lockfile"
        npm_registries
        if grep -q '^missing ' "$new.check"; then
          dropped=$(grep -c '^missing ' "$new.check")
          # npm sbom --omit dev drops a workspace's production dependency that
          # the root lists as a dev dependency. A larger inventory is better
          # than a missing package.
          if ! npm_sbom; then
            if npm_try_optional_fallback; then
              npm_fallback=1
            else
              npm_refuse "npm sbom failed without --omit dev, after --omit dev left out $dropped production package(s) the lockfile lists."
            fi
          fi
          if [ "$npm_fallback" = 0 ]; then
            safe node -e "$npm_check" "$lockfile" "$new" >"$new.check" || refuse "could not cross-check the SBOM against the lockfile"
            npm_registries
            grep -q '^missing ' "$new.check" && refuse "the SBOM lacks packages the lockfile lists; not trusted"
            mode="dev dependencies included: npm sbom --omit dev dropped $dropped production package(s)"
          fi
        elif grep -q '^dev_only ' "$new.check"; then
          # Build-tooling lockfiles (e.g. frontend bundlers, asset pipelines) list
          # only devDependencies; omitting dev leaves only the root subject.
          if ! npm_sbom; then
            if npm_try_optional_fallback; then
              npm_fallback=1
            else
              npm_refuse "npm sbom failed without --omit dev on a dev-dependencies-only lockfile."
            fi
          fi
          if [ "$npm_fallback" = 0 ]; then
            safe node -e "$npm_check" "$lockfile" "$new" >"$new.check" || refuse "could not cross-check the SBOM against the lockfile"
            npm_registries
            mode="dev dependencies included (lockfile lists build/dev dependencies only)"
          fi
        elif grep -q '^dev_omitted ' "$new.check"; then
          _dev_om=$(sed -n 's/^dev_omitted //p' "$new.check" | head -1)
          if [ "${_dev_om:-0}" -gt 0 ] 2>/dev/null; then
            safe node -e '
              const fs = require("fs");
              const p = process.argv[1], n = process.argv[2];
              const d = JSON.parse(fs.readFileSync(p, "utf8"));
              d.metadata = d.metadata || {};
              d.metadata.properties = (d.metadata.properties || []).filter((x) => x && x.name !== "patchkeep:npm:dev_omitted");
              d.metadata.properties.push({ name: "patchkeep:npm:dev_omitted", value: String(n) });
              fs.writeFileSync(p, JSON.stringify(d) + "\n");
            ' "$new" "$_dev_om" 2>/dev/null || true
          fi
        fi
        [ "$npm_fallback" = 1 ] || [ "$stand_in" = 0 ] || mode="$mode; package.json has no \"version\", so npm read a private copy with a stand-in version, never sent"
      fi
    elif command -v python3 >/dev/null 2>&1; then
      _npm_mode=$(npm_lockfile_extract "$lockfile" "$repo/package.json" "$new" "$new.check" 2>"$new.err") || refuse "could not read package-lock.json offline.$(detail python3 "$new.err")"
      if [ "$_npm_mode" = dev_only ]; then
        mode="dev dependencies included (read directly from package-lock.json offline)"
      else
        mode="dev dependencies omitted (read directly from package-lock.json offline)"
      fi
    elif command -v npm >/dev/null 2>&1; then
      _nv=$(safe npm --offline --version 2>/dev/null | head -1 | tr -d '[:space:]')
      hint "Upgrade npm to 10.2+ (or install python3 for offline package-lock.json reading), then run this again."
      refuse "npm ${_nv:-installed} is too old for 'npm sbom' (requires npm 10.2+) and python3 is not installed"
    else
      tool_hint "npm (10.2+) or python3" "command -v npm || command -v python3"
      refuse "npm is not installed (and python3 is not available for offline lockfile reading)"
    fi ;;
  yarn)
    command -v python3 >/dev/null 2>&1 || { tool_hint python3; refuse "python3 is not installed"; }
    if ! yarn_v1_extract "$repo" "$new" >"$new.check" 2>"$new.err"; then
      refuse "could not parse yarn.lock.$(detail python3 "$new.err")"
    fi
    mode="yarn.lock (v1 classic) read offline (locked packages)" ;;
  go-modules)
    # A repository that builds as a workspace (its own go.work, as Grafana's)
    # is read as one: its modules are main modules, never sent. Any other
    # go.work, such as one in a parent directory, is ignored. go matches the
    # file's directory physically, so the path is resolved (/tmp on macOS is
    # a symbolic link).
    gowork=off
    [ -f "$repo/go.work" ] && { require_readable_file "$repo/go.work"; gowork="$(cd "$repo" && pwd -P)/go.work"; }
    [ -f "$repo/go.mod" ] && require_readable_file "$repo/go.mod"
    go_fallback=0
    go_fallback_reason=""
    if ! command -v go >/dev/null 2>&1; then
      go_fallback=1
      go_fallback_reason="go is not installed on this machine"
    else
      # Modules the packages of this module import, not their tests; local
      # replacements are counted, never named. go reads vendor/ when present
      # and never edits go.mod.
      tmpl='{{with .Module}}{{if not .Main}}{{with .Replace}}{{if .Version}}{{printf "%q %q" .Path .Version}}{{else}}local{{end}}{{else}}{{printf "%q %q" .Path .Version}}{{end}}{{end}}{{end}}'
      # An empty GOFLAGS falls back to a "go env -w" setting, so the mode is
      # also given on the command line, where it wins.
      gomod=-mod=readonly
      [ -f "$repo/vendor/modules.txt" ] && gomod=-mod=vendor
      go_targets=$(go_list_targets)
      [ -n "$go_targets" ] || go_targets="./..."
      if ! (cd "$repo" && set -- $go_targets && safe GOENV=off GONOPROXY=none GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS= GOWORK="$gowork" ${goos:+GOOS=$goos} ${goarch:+GOARCH=$goarch} \
        go list "$gomod" -deps -f "$tmpl" "$@") >"$new.lock" 2>"$new.err"; then
        # if go.mod needs a newer Go than this machine's, fall back
        # offline to vendor/modules.txt or go.mod instead of hard-blocking.
        need=$(sed -n 's/.*requires go >= \([0-9][0-9.a-z]*\) (running go \([0-9][0-9.a-z]*\).*/\1 \2/p' "$new.err" | head -1)
        if [ -n "$need" ]; then
          go_fallback=1
          go_fallback_reason="go.mod needs Go ${need%% *}; this machine has Go ${need#* }"
        else
          this_cmd
          hint "Download the modules yourself in the repository with go mod download (it contacts the Go module proxy), then run the same command again:" "$cmdbuf"
          refuse "go list failed; modules may be missing from the module cache (run 'go mod download' yourself) or go.mod may need a newer Go.$(detail go "$new.err")"
        fi
      fi
    fi
    if [ "$go_fallback" = 1 ]; then
      go_offline_extract >"$new.lock" || refuse "could not read Go modules offline from vendor/modules.txt or go.mod"
    fi
    sort -u "$new.lock" | grep . >"$new.check" || true
    if grep -v -e '^local$' -e '^"[^"\\]*" "[^"\\]*"$' "$new.check" >/dev/null; then refuse "go list printed an unexpected line; not trusted"; fi
    # emit go.mod facts (for stdlib floor) and main_modules
    # (collector-local only, so same-org sibling modules stay private when GOPRIVATE is unset).
    { printf '{"omitted_count":%s,"components":[{"ecosystem":"golang","name":"stdlib","version":""}' "$(grep -c '^local$' "$new.check" || true)"
      grep -v '^local$' "$new.check" | sed 's/^\("[^"]*"\) \("[^"]*"\)$/,{"ecosystem":"golang","name":\1,"version":\2}/' | tr -d '\n'
      printf '],"go_mod":['
      sep=
      for m in $(go_mods); do
        set -- $(go_line "$repo/$m")
        printf '%s{"file":"%s","go":"%s","toolchain":%s}' "$sep" "$(say "$m" | sed 's/[^A-Za-z0-9._/+@-]/?/g')" "$(say "${1#-}" | sed 's/[\\"]/\\&/g')" "$2"
        sep=,
      done
      printf '],"main_modules":['
      msep=
      for m in $(go_mods); do
        mp=$(go_module_path "$repo/$m")
        [ -n "$mp" ] || continue
        printf '%s"%s"' "$msep" "$(say "$mp" | sed 's/[\\"]/\\&/g')"
        msep=,
      done
      printf ']}\n'; } >"$new"
    if [ "$go_fallback" = 1 ]; then
      if [ -f "$repo/vendor/modules.txt" ]; then
        mode="vendor/modules.txt read offline ($go_fallback_reason; test or unused modules may be included)"
      else
        mode="go.mod read offline ($go_fallback_reason; indirect or test modules may be included)"
      fi
    else
      mode="module requirements of the build, tests excluded, Go version not observed (go.mod's go line read as text)"
    fi
    [ "$gowork" = off ] || mode="$mode, read as the repository's go.work workspace" ;;
  python)
    command -v python3 >/dev/null 2>&1 || { tool_hint python3; refuse "python3 is not installed"; }
    py_input=
    if [ -f "$repo/uv.lock" ]; then
      py_input="uv.lock"
      mode="uv.lock read offline (locked packages)"
    elif [ -f "$repo/requirements.txt" ]; then
      py_input="requirements.txt"
      mode="requirements.txt read offline (exact pins only)"
    else
      refuse "no uv.lock or requirements.txt in $repo"
    fi
    require_readable_file "$repo/$py_input"
    if ! python_extract "$repo" "$new" "$py_input" >"$new.check" 2>"$new.err"; then
      py_kind=$(head -1 "$new.err" | cut -d: -f1)
      case "$py_kind" in
        UNPINNED)
          this_cmd
          hint "Use uv.lock, pin exact == versions in requirements.txt (for example with pip freeze > requirements.txt from an active virtualenv, then run --stack python), or export a CycloneDX SBOM and pass --sbom FILE. Then run:" "$cmdbuf"
          refuse "requirements.txt contains unpinned dependency range(s) or bare package(s); refusing rather than guessing versions.$(detail python3 "$new.err")" ;;
        ESCAPE)
          refuse "Python input or include (-r) escapes the repository or forms a cycle.$(detail python3 "$new.err")" ;;
        *)
          refuse "could not parse Python $py_input.$(detail python3 "$new.err")" ;;
      esac
    fi ;;
  sbom)
    require_readable_file "$sbom"
    cp "$sbom" "$new"
    mode="your SBOM, as generated" ;;
  host)
    hostkind= inferred=0
    host_scan ;;
esac

spin_stop
case "$stack" in
  npm) ok "$(pl "$(grep -o '"purl"' "$new" 2>/dev/null | wc -l | tr -d ' ')" package packages) listed" ;;
  yarn) ok "$(pl "$(cat "$new.check" 2>/dev/null || echo 0)" package packages) listed" ;;
  go-modules) ok "$(pl "$(grep -vc '^local$' "$new.check" || true)" module modules) listed" ;;
  python) ok "$(pl "$(cat "$new.check" 2>/dev/null || echo 0)" package packages) listed" ;;
  host) if [ "$hostkind" = macos ]; then ok "$(pl $((brew_n + cask_n)) "Homebrew package" "Homebrew packages") listed"; else ok "$(pl "$total" "installed package" "installed packages") listed"; fi ;;
esac
case "$mode" in
  "dev dependencies omitted") ok "dev dependencies omitted" ;;
  "dev dependencies included"*) warn "$mode, so that no production package is missed" ;;
  *) ok "$mode" ;;
esac

if [ "$stack" != go-binary ]; then
  step "Writing the inventory" "$(tilde "$out")"
  [ -s "$new" ] || refuse "the generator wrote nothing"
  head -c 1 "$new" | grep -q '{' || refuse "the generator did not write JSON"
  [ -f "$out" ] && cp -p "$out" "$prev"
  mv -f "$new" "$out"
  installed=1
  ok "written, readable only by you"
else
  step "Nothing to write" "PatchKeep reads the binary itself"
  [ -f "$out" ] || refuse "the Go binary named in the config does not exist: $out"
  require_readable_file "$out"
  mode="build information of the binary"
  ok "the binary's build information is the inventory"
fi

step "Checking what may be sent" "nothing is sent"
spin "patkp collect --review"
if ! safe COLUMNS=160 "$collector" collect --config "$config" --review --full --plain >"$new.review" 2>&1; then
  why=$(sed -n 's/^ *x  //p' "$new.review" | head -1)
  refuse "patkp collect --review refused the inventory: ${why:-$(tail -1 "$new.review")}"
fi
spin_stop
review=$(cat "$new.review")
sent_names=$(say "$review" | grep '^{"run_id"' | grep -o '"name":"[^"]*"' | sed 's/"name":"//; s/"$//' | sort -u)
case "$stack:$hostkind:$review" in
  host:macos:*) ;;
  host:*"It lists no package of a covered ecosystem"*)
    [ "$scheduled" = 1 ] && refuse "no installed package can be checked: every one is held, so nothing would be matched; run this script without --scheduled to see why"
    { say "$review" | sed -n '/^Not covered/,$p'; } >&2
    case "$hostkind" in
      alpine) hint "Each package above says why it is held. A package from another repository is not covered by Alpine's advisories; apk's indexes (apk update, which contacts your mirrors) let the scan tell the origin of the others." ;;
      ubuntu|debian) hint "Each package above says why it is held. A package installed from another publisher (nginx.org, Docker) is not covered by the distribution's advisories; apt's lists (apt update, which contacts your mirrors) let the scan tell the origin of the others." ;;
      *) hint "Each package above says why it is held. A package whose vendor is not the distribution's is another publisher's and is never sent." ;;
    esac
    refuse "no installed package can be checked: every one is held in the list above (see why), so nothing would be matched" ;;
  *"It lists no package of a covered ecosystem"*) refuse "the inventory lists no package of a covered ecosystem; a failed generator writes such a stub" ;;
esac
if [ "$stack" = npm ]; then
  # A name the owner chose to Track is sent by that choice, flagged as
  # tracked; it is no leak.
  tracked_names=$(say "$review" | sed -n '/^Tracked by your choice/,/^[^ ]/p' | sed -n 's/^  npm\///p')
  leak=
  for n in $(sed -n 's/^link //p' "$new.check"); do
    if say "$sent_names" | grep -qxF "$n" && ! say "$tracked_names" | grep -qxF "$n"; then leak="$leak $n"; fi
  done
  # Workspace names have no download location, so the collector would send
  # an unscoped one as a public package. Keep local holds them
  # back; one command does it for all of them, after they are listed here
  #.
  if [ -n "$leak" ]; then
    nleak=$(say $leak | wc -w | tr -d ' ')
    [ "$scheduled" = 1 ] && refuse "$nleak workspace, linked or local packages would be sent as public; run this script without --scheduled to see them"
    for n in $leak; do say "npm/$n"; done >"$held_file"
    cmd_new "$collector" collect; cmd_opt --config "$config"; cmd_opt --keep-local-from "$held_file"; c1=$cmdbuf
    this_cmd; c2=$cmdbuf
    hint "Keep them all local in one step; they are never sent:" "$c1
@@then check again (to send one you publish yourself, Track it instead: --track npm/NAME):
$c2"
    refuse "$nleak workspace, linked or local packages would be sent as public:$(say $leak | tr ' ' '\n' | head -10 | sed 's/^/ /' | tr -d '\n')$( [ "$nleak" -gt 10 ] && printf ', +%s more' $((nleak - 10)) ) (all of them listed in held-names.txt, in the source's folder)"
  fi
fi
case "$stack" in go-modules|go-binary)
  # Modules Go treats as private must be private patterns too: a private
  # module on a public host name looks public to the collector.
  # enforce GOPRIVATE/GONOPROXY/GONOSUMDB from the environment even when
  # the go binary is absent (offline fallback mode).
  patterns=$(tr -d '\n' <"$config" | sed -n 's/.*"private_patterns"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | tr ',' '\n' | sed 's/^[[:space:]]*"//; s/"[[:space:]]*$//')
  go_priv_raw=$(
    printf '%s\n%s\n%s\n' "${GOPRIVATE:-}" "${GONOPROXY:-}" "${GONOSUMDB:-}"
    if command -v go >/dev/null 2>&1; then
      (cd "${repo:-$HOME}" && safe GOPROXY=off GOTOOLCHAIN=local GOFLAGS= go env GOPRIVATE GONOPROXY GONOSUMDB 2>/dev/null)
    fi
  )
  missing=
  for g in $(printf '%s\n' "$go_priv_raw" | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep . | sort -u); do
    say "$patterns" | grep -qxF "$g" || missing="$missing $g"
  done
  if [ -n "$missing" ] && [ "$scheduled" = 1 ]; then
    refuse "$(say $missing | wc -w | tr -d ' ') GOPRIVATE patterns are missing from \"private_patterns\"; run this script without --scheduled to see them"
  fi
  if [ -n "$missing" ]; then
    this_cmd
    hint "Add each pattern to \"private_patterns\" in $config, then run the same command again:" "$cmdbuf"
    refuse "go env names private modules that the config's \"private_patterns\" lacks:$missing. Add them, then run this again"
  fi ;;
esac
summary=$(say "$review" | grep -E '^[A-Za-z0-9 ]+ input: [0-9]+ rows to send, [0-9]+ omitted\.$' | tail -1)
rows=$(say "$summary" | sed -n 's/.* input: \([0-9]*\) rows to send, \([0-9]*\) omitted\.$/\1/p')
omitted=$(say "$summary" | sed -n 's/.* input: \([0-9]*\) rows to send, \([0-9]*\) omitted\.$/\2/p')
section() { say "$review" | sed -n "/^$1/,/^[^ ]/p" | grep '^  ' | sed 's/^  //' || true; }
awaiting_list=$(section 'Awaiting your choice' | grep -v "the inventory's own subject" | sed 's/  (.*$//' || true)
awaiting=$(say "$awaiting_list" | grep -c . || true)
subject=$(section 'Awaiting your choice' | grep "the inventory's own subject" | sed 's/  (.*$//' | head -1 || true)
kept_list=$(section 'Kept local by your choice' | sed 's/  (.*$//')
tracked_list=$(section 'Tracked by your choice')
first5() { say "$1" | grep . | awk -v n="$2" 'NR <= n { printf "%s%s", (NR > 1 ? ", " : ""), $0 } END { if (NR > n) printf ", +%d more", NR - n }'; }

if [ "$scheduled" = 1 ]; then
  say "$(now) patkp-inventory: $stack, $mode. $summary $awaiting awaiting a choice (kept local)."
else
  sample=$(say "$review" | grep '^{"run_id"' | grep -o '{"ecosystem":"[^"]*","name":"[^"]*","version":"[^"]*"' |
    sed 's/{"ecosystem":"\([^"]*\)","name":"\([^"]*\)","version":"\([^"]*\)"/\1\/\2 \3/; s/ $/ version unknown/' | head -3)
  if [ "${rows:-0}" -gt 0 ]; then
    ok "$(pl "$rows" package packages) to send: $(first5 "$sample" 3)$( [ "$rows" -gt 3 ] && printf ', +%s more' "$(th $((rows - 3)))")"
  else
    ok "no package to send"
  fi
  # rows of types nothing matches yet, sent so they match once
  # the data is loaded, shown as their own block before anything is sent.
  wait_head=$(say "$review" | sed -n 's/^Sent so PatchKeep can check them once it has advisory data (\(.*\)):$/\1/p' | head -1)
  [ -n "$wait_head" ] && warn "Sent so PatchKeep can check them once it has advisory data: $wait_head: $(first5 "$(section 'Sent so PatchKeep can check')" 5)"
  [ "$awaiting" -gt 0 ] && warn "$(th "$awaiting") held on this machine until you choose: $(first5 "$awaiting_list" 5)"
  [ -n "$subject" ] && ok "$subject is the inventory's own subject: held, never sent unless you Track it"
  [ -n "$tracked_list" ] && ok "$(say "$tracked_list" | grep -c .) tracked by your choice: sent, shown as not covered by public advisories: $(first5 "$tracked_list" 5)"
  [ -n "$kept_list" ] && ok "$(say "$kept_list" | grep -c .) kept local by your choice: $(first5 "$kept_list" 5)"
  nc=$(say "$review" | sed -n 's/^Not covered, listed and never sent (\([0-9]*\);.*/\1/p')
  if [ -n "$nc" ]; then
    warn "$(th "$nc") not covered, listed and never sent (no choice to make):"
    section 'Not covered' | sed 's/^/         /'
  fi
  counted=$(section 'Counted and never sent' | awk '{ n += $1 } END { print n + 0 }')
  [ "$counted" -gt 0 ] && ok "$(th "$counted") counted and never sent: $(section 'Counted and never sent' | sed 's/^ *\([0-9]*\)  /\1 /' | awk '{ printf "%s%s", (NR > 1 ? "; " : ""), $0 }')"
  # The Go standard library row, in plain words (the full reasoning is in
  # --full).
  # A binary's row carries the Go it was built with; no go.mod floor.
  fl=
  [ "$stack" = go-binary ] || fl=$(say "$review" | grep '^Go standard library: ' | head -1)
  case "$fl" in
    *"declares at least Go "*) text 9 "Go standard library: at least Go $(say "$fl" | sed 's/.*declares at least Go \([^,]*\),.*/\1/'), as go.mod enforces it; the exact Go version is unknown (declared, not observed)." ;;
    *"but not as an enforced minimum"*) text 9 "Go standard library: version unknown. go.mod says Go $(say "$fl" | sed 's/.*declares Go \([^,]*\), but.*/\1/') but does not enforce it as a minimum, so it is not sent. Nothing for you to do." ;;
    "") ;;
    *) text 9 "Go standard library: version unknown; go.mod states no Go version the collector can read. Nothing for you to do." ;;
  esac
  [ -n "$note" ] && warn "Not read by this helper:$note (it reads npm, Go and Python only; PatchKeep also covers Rust crates, Ruby gems, NuGet packages, Composer packages and Maven artifacts, which the coding-agent prompt can inventory from their lockfiles; the rest is not covered)."
  if [ "$stack" = host ]; then
    if [ "$hostkind" = macos ]; then
      warn "This scan cannot see: software not installed by Homebrew (a program copied into /usr/local or /opt, language packages from pip, npm or gem) or containers/images on this machine."
    else
      rb_txt=no
      [ "${host_rr:-false}" = true ] && rb_txt=yes
      if [ -n "${host_rk:-}" ]; then
        warn "This scan cannot see: software not installed by the package manager (a program copied into /usr/local or /opt, language packages from pip, npm or gem) or containers/images on this machine. Host runtime sent with inventory: running kernel $host_rk (reboot required: $rb_txt)."
      else
        warn "This scan cannot see: software not installed by the package manager (a program copied into /usr/local or /opt, language packages from pip, npm or gem) or containers/images on this machine. Host runtime sent with inventory: reboot required: $rb_txt."
      fi
    fi
    if [ "$hostkind" = macos ]; then
      text 9 "Official Homebrew tap formulae and casks (homebrew/core, homebrew/cask) are matched against curated NVD and CISA KEV advisories (niche unmapped utilities are skipped rather than guessed); anything from another tap is held until you choose. macOS's own components are not listed."
      awk -F'\t' '{ printf "         %s %s %s%s\n", ($1 == "cask" ? "cask   " : "formula"), $2, $3, (($1 == "formula" && $4 == "homebrew/core") || ($1 == "cask" && $4 == "homebrew/cask") ? "" : ($4 == "" ? "  (tap not stated: held)" : "  (tap " $4 ": held)")) }' "$new.pkgs"
    fi
    case "$hostkind" in
      alpine) warn "Alpine packages are sent as their origin package, from Alpine's own repositories only; a package from another repository or of unknown origin is listed above and never sent." ;;
      ubuntu|debian|macos) ;;
      # The collector review above identifies unsupported releases. Do not
      # infer missing advisory coverage from the use of RPM.
      *) text 9 "Only distribution packages are eligible for matching. Check the report for advisory coverage of this release." ;;
    esac
  fi
  if [ "$full" = 1 ]; then
    say ""
    say " The exact review, with every request byte for byte:"
    say "$review"
  fi
fi
installed=0
# Record last_stack and last_repo in local meta.json (mode 0600, never sent)
# while preserving existing fields and multi-target configurations so
# subsequent config-only sends and Show plist / scheduling retain --stack.
if [ "$scheduled" = 0 ] && [ -n "${config_dir:-}" ] && [ -d "$config_dir" ] && [ "$stack" != auto ]; then
  _meta_repo=$repo
  [ "$stack" = sbom ] && _meta_repo=$sbom
  case "$stack" in host|go-binary) _meta_repo= ;; esac
  if command -v python3 >/dev/null 2>&1; then
    safe python3 - "$config_dir/meta.json" "$stack" "$_meta_repo" <<'PYMETA' 2>/dev/null || true
import json, os, sys
meta_path, stack, repo = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.islink(meta_path):
    sys.exit(0)
meta = {}
if os.path.isfile(meta_path):
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            meta = loaded
    except Exception:
        sys.exit(0)
targets = meta.get("last_targets")
if isinstance(targets, list) and len(targets) > 1:
    sys.exit(0)
meta["last_stack"] = stack
if repo:
    meta["last_repo"] = repo
meta["last_targets"] = [{"stack": stack, "path": repo or meta.get("last_repo", "")}]
tmp = meta_path + ".tmp." + str(os.getpid())
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, meta_path)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PYMETA
  elif command -v node >/dev/null 2>&1; then
    safe node -e '
      const fs = require("fs");
      const [metaPath, stack, repo] = process.argv.slice(1);
      if (fs.existsSync(metaPath) && fs.lstatSync(metaPath).isSymbolicLink()) process.exit(0);
      let meta = {};
      if (fs.existsSync(metaPath)) {
        try {
          const loaded = JSON.parse(fs.readFileSync(metaPath, "utf8"));
          if (loaded && typeof loaded === "object" && !Array.isArray(loaded)) meta = loaded;
        } catch { process.exit(0); }
      }
      if (Array.isArray(meta.last_targets) && meta.last_targets.length > 1) process.exit(0);
      meta.last_stack = stack;
      if (repo) meta.last_repo = repo;
      meta.last_targets = [{ stack, path: repo || meta.last_repo || "" }];
      const tmp = metaPath + ".tmp." + process.pid;
      fs.writeFileSync(tmp, JSON.stringify(meta, null, 2) + "\n", { mode: 0o600 });
      fs.renameSync(tmp, metaPath);
    ' "$config_dir/meta.json" "$stack" "$_meta_repo" 2>/dev/null || true
  fi
fi
footer="Nothing was sent. The new inventory is written and stays until the next run."

if [ "$send" = 1 ]; then
  if [ "$awaiting" -gt 0 ]; then
    say "$awaiting_list" >"$held_file"
    cmd_new "$collector" collect; cmd_opt --config "$config"; cmd_opt --keep-local-held; c1=$cmdbuf
    this_cmd --send; c2=$cmdbuf
    hint "Keep them all local in one step; they are never sent:" "$c1
@@then send (or Track one by name first: --track ecosystem/name):
$c2"
    refuse "$awaiting identities await a choice; record --track or --keep-local for each before sending"
  fi
  step "Sending to PatchKeep at ${pk_host:-the address in source.json}" "only these rows, over TLS"
  spin "sending $(th "${rows:-0}") rows"
  rc=0
  if [ "$hostkind" = macos ]; then
    # A Mac with no Homebrew package sends an empty inventory, which says
    # so, rather than refusing.
    safe COLUMNS=160 "$collector" collect --config "$config" --allow-empty --plain >"$new.sent" 2>&1 || rc=$?
  else
    safe COLUMNS=160 "$collector" collect --config "$config" --plain >"$new.sent" 2>&1 || rc=$?
  fi
  spin_stop
  if [ "$rc" != 0 ]; then
    why=$(sed -n 's/^ *x  //p' "$new.sent" | head -1)
    [ -n "$why" ] || why=$(tail -1 "$new.sent")
    case "$why" in
      *"(401)"*)
        footer="The inventory is written and the run is kept on this machine; it goes first once the token is replaced."
        cmd_new "$collector" collect; cmd_opt --setup "$HOME/Downloads/patkp-setup-$(basename "$config_dir").json"; c1=$cmdbuf
        this_cmd --send
        hint "In the console, open the source and choose Download setup for a new token. Then run this, which replaces the token and keeps your source.json:" "$c1
@@and send again:
$cmdbuf" ;;
      *"run kept"*)
        footer="The inventory is written and the run is kept on this machine; it goes first next time, so nothing is lost."
        this_cmd --send
        hint "Nothing is lost: the run is kept on this machine and goes first. When PatchKeep can be reached, run the same command again:" "$cmdbuf" ;;
    esac
    refuse "$why"
  fi
  sed -n 's/^ *!  \(A run kept from an earlier attempt.*\)/\1/p' "$new.sent" | while IFS= read -r l; do warn "$l"; done
  acc=$(sed -n 's/^ *ok \(Accepted at .*\)/\1/p' "$new.sent" | head -1)
  ok "${acc:-Accepted}"
  sed -n 's/^ *!  \(Unchanged since .*\)/\1/p' "$new.sent" | while IFS= read -r l; do warn "$l"; done
  this_cmd --send
  if grep -q 'A run kept from an earlier attempt' "$new.sent"; then
    next_say "The kept run went first. Send the current inventory now:"
  else
    next_say "PatchKeep matches it now; its risks show in the console within a minute or two. To refresh later, run the same command again, or add the console's schedule line:"
  fi
  next_cmd "$cmdbuf"
elif [ "$scheduled" = 0 ]; then
  step "Review"
  text 6 "Nothing has been sent."
  if [ "$awaiting" -gt 0 ]; then
    cmd_new "$collector" collect; cmd_opt --config "$config"; cmd_opt --keep-local-held
    next_say "Choose for the $(th "$awaiting") held. Keep them all local, which never sends them:"
    next_cmd "$cmdbuf"
    cmd_new "$collector" collect; cmd_opt --config "$config"; cmd_opt --track "$(say "$awaiting_list" | head -1)"
    next_say "or send one by name (Track), shown as not covered by public advisories:"
    next_cmd "$cmdbuf"
    this_cmd --send
    next_say "then send:"
    next_cmd "$cmdbuf"
  else
    this_cmd --send
    next_say "Send it:"
    next_cmd "$cmdbuf"
  fi
fi
