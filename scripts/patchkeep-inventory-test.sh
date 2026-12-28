#!/bin/sh
# Portable offline inventory checks. Go and Python 3 create a synthetic
# module cache in the temporary lab. No registry or server is required.
set -eu
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
helper="$root/scripts/patchkeep-inventory.sh"
fixtures="$root/scripts/testdata/inventory"
base=${PK_LAB:-/tmp}
mkdir -p "$base"
base=$(cd "$base" && pwd)
lab=$(mktemp -d "$base/pk-lab.XXXXXX")
# Individual presentation tests supply narrower widths explicitly.
export COLUMNS=160
trap 'if [ -d "$lab/modules" ]; then chmod -R u+w "$lab/modules"; fi; rm -rf "$lab"' EXIT
pass=0 fail=0 skip=0
ok() { pass=$((pass+1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/      /'; return 0; }
skipped() { skip=$((skip+1)); printf 'skip  %s (%s)\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }

# run NAME EXPECTED-EXIT [helper args...]: output in $out, status in $rc.
run() {
  name=$1 want=$2; shift 2
  set +e
  out=$(cd "$lab" && /bin/sh "$helper" --collector "$lab/patchkeep" "$@" 2>&1)
  rc=$?
  set -e
  if [ "$rc" = "$want" ]; then return 0; fi
  bad "$name: exit $rc, want $want" "$out"
  return 1
}
# The helper wraps long lines to the terminal's width, so a
# phrase is also looked for with the lines joined and spaces squeezed.
joined() { printf '%s\n' "$1" | sed 's/^ *//' | tr '\n' ' ' | tr -s ' '; }
found() { printf '%s\n' "$out" | grep -qF -- "$1" || joined "$out" | grep -qF -- "$(joined "$1" | sed 's/ $//')"; }
has() { if found "$2"; then ok "$1"; else bad "$1: output lacks '$2'" "$out"; fi; }
lacks() { if found "$2"; then bad "$1: output has '$2'" "$out"; else ok "$1"; fi; }

# A config per case: input and spool in the lab, outside every repository.
serial=0
config() { # name input format [patterns-json]
  serial=$((serial+1))
  mkdir -p "$lab/cfg/$1"
  printf '{"source":"00000000-0000-4000-8000-%012d","url":"https://127.0.0.1:9","ca_file":"ca.pem","token_file":"source.token","spool_dir":"spool","input":"%s","format":"%s","private_patterns":%s,"consent_file":"consent.json"}\n' \
    "$serial" "$2" "$3" "${4:-[]}" >"$lab/cfg/$1/source.json"
  printf '%s' "$lab/cfg/$1/source.json"
}
copy() { cp -R "$fixtures/$1" "$lab/$2"; printf '%s' "$lab/$2"; } # fixture destination

have go || { echo "go is required to build the collector"; exit 1; }
(cd "$root" && go build -o "$lab/patchkeep" ./cmd/patkp)

# --- usage and environment ----------------------------------------------
c=$(config usage inventory.json "")
run "usage: --scheduled with --send" 2 --config "$c" --scheduled --send && ok "usage: --scheduled with --send refused"
run "usage: unknown stack" 2 --config "$c" --stack maven && ok "usage: unknown stack refused"
run "usage: unknown flag names offending option" 2 --config "$c" --repp /tmp && has "unknown option names --repp" "patkp-inventory.sh: unknown option: --repp"
run "usage: missing flag value names offending option" 2 --config "$c" --repo && has "missing value names --repo" "patkp-inventory.sh: missing value for --repo"
set +e; out=$(env -i PATH="$PATH" /bin/sh "$helper" --config "$c" --collector "$lab/patchkeep" 2>&1); rc=$?; set -e
[ "$rc" = 1 ] && has "refuses without HOME" "HOME is not set" || bad "refuses without HOME: exit $rc" "$out"
empty=$(mkdir -p "$lab/empty" && printf '%s' "$lab/empty")
run "no stack" 1 --config "$c" --repo "$empty" && has "refuses a repository without npm, Go or Python" "PatchKeep covers npm, Go and Python"
mkdir -p "$lab/nolock" && cp "$fixtures/npm-app/package.json" "$lab/nolock/"
run "no lockfile" 1 --config "$c" --repo "$lab/nolock" && has "refuses package.json without a lockfile, installs nothing" "has no lockfile"
[ ! -e "$lab/nolock/package-lock.json" ] && ok "no lockfile was created" || bad "a lockfile was created"
yarn=$(copy yarn-app yarn)
run "yarn" 0 --config "$c" --repo "$yarn" --full && {
  has "yarn classic: sends debug" '"name":"debug","version":"4.4.3"'
  has "yarn classic: holds the app itself" "npm/lab-npm-app"
}
# A repository with go.mod beside yarn.lock: the several-stacks refusal asks
# for --stack, and --stack yarn scans Yarn classic v1 offline.
printf 'module example.org/lab\n\ngo 1.22\n' >"$yarn/go.mod"
run "yarn and go" 1 --config "$c" --repo "$yarn" && has "names both stacks" "found several stacks ( yarn go-modules )"
run "--stack yarn" 0 --config "$c" --repo "$yarn" --stack yarn --full && has "--stack yarn scans Yarn classic v1" '"name":"debug","version":"4.4.3"'
# Yarn Berry (v2+) is refused cleanly with an actionable SBOM/coding-agent hint.
mkdir -p "$lab/yarn-berry" && printf '__metadata:\n  version: 8\n' >"$lab/yarn-berry/yarn.lock"
run "yarn berry" 1 --config "$c" --repo "$lab/yarn-berry" --stack yarn && has "yarn berry refused with actionable hint" "Yarn Berry (v2+)"
# Go repo newer than local toolchain falls back offline
# to go.mod and holds same-org sibling modules local without GOPRIVATE set.
mkdir -p "$lab/go-newer"
cat >"$lab/go-newer/go.mod" <<'EOF'
module github.com/acme-corp/service

go 1.99.0

require (
	github.com/acme-corp/private-lib v0.4.0
	github.com/gorilla/websocket v1.5.3
)
EOF
run "go offline fallback + same-org hold" 0 --config "$c" --repo "$lab/go-newer" --stack go-modules --full && {
  has "go offline fallback: mentions go.mod read offline" "go.mod read offline"
  has "go offline fallback: sends public gorilla/websocket" '"name":"github.com/gorilla/websocket","version":"v1.5.3"'
  lacks "go offline fallback: never sends same-org private-lib" '"name":"github.com/acme-corp/private-lib"'
}
# Yarn v1 preserves private http:// registry provenance (held local)
# and resolves npm: aliases to their real package names.
mkdir -p "$lab/yarn-edge"
cat >"$lab/yarn-edge/yarn.lock" <<'EOF'
# yarn lockfile v1

secret-pkg@^1.0.0:
  version "1.0.0"
  resolved "http://registry.corp.example/secret-pkg/-/secret-pkg-1.0.0.tgz#abc"

"my-alias@npm:lodash@^4.17.21":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#def"

parent-pkg@^2.0.0:
  version "2.0.1"
  resolved "https://registry.yarnpkg.com/parent-pkg/-/parent-pkg-2.0.1.tgz#ghi"
  dependencies:
    version "^1.0.0"
    resolved "^1.0.0"
EOF
run "yarn v1 http private registry + npm alias + nested deps" 0 --config "$c" --repo "$lab/yarn-edge" --stack yarn --full && {
  has "yarn v1: holds http private registry package local" "npm/secret-pkg  (names a registry or download location)"
  lacks "yarn v1: never sends http private registry package" '"name":"secret-pkg"'
  has "yarn v1: resolves npm alias to real lodash package" '"name":"lodash","version":"4.17.21"'
  has "yarn v1: nested version/resolved deps do not overwrite parent" '"name":"parent-pkg","version":"2.0.1"'
}
# no-Go fallback still enforces GOPRIVATE from environment.
set +e
out=$(cd "$lab" && GOPRIVATE="github.com/vendor-corp/*" PATH="/usr/bin:/bin" /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$lab/go-newer" --stack go-modules 2>&1)
rc=$?
set -e
[ "$rc" = 1 ] && has "no-Go fallback enforces GOPRIVATE env" "github.com/vendor-corp/*" || bad "no-Go fallback GOPRIVATE exit $rc" "$out"
# offline go.work fallback applies go.work replaces and excludes workspace main modules.
mkdir -p "$lab/go-work-fb/app" "$lab/go-work-fb/shared"
cat >"$lab/go-work-fb/go.work" <<'EOF'
go 1.99.0

use (
	./app
	./shared
)

replace github.com/gorilla/websocket => ./local-fork
EOF
cat >"$lab/go-work-fb/app/go.mod" <<'EOF'
module github.com/example-org/app

go 1.99.0

require (
	github.com/example-org/shared v0.0.0
	github.com/gorilla/websocket v1.5.3
	github.com/pkg/errors v0.9.1
)
EOF
cat >"$lab/go-work-fb/shared/go.mod" <<'EOF'
module github.com/example-org/shared

go 1.99.0

require github.com/pkg/errors v0.8.1
EOF
run "go.work offline fallback" 0 --config "$c" --repo "$lab/go-work-fb" --stack go-modules --full && {
  has "retains app's pkg/errors v0.9.1" '"name":"github.com/pkg/errors","version":"v0.9.1"'
  has "retains shared's pkg/errors v0.8.1 order-independently" '"name":"github.com/pkg/errors","version":"v0.8.1"'
  lacks "local go.work replace excludes gorilla/websocket" '"name":"github.com/gorilla/websocket"'
  lacks "excludes workspace main module shared" '"name":"github.com/example-org/shared"'
}
run "--stack npm beside yarn.lock" 1 --config "$c" --repo "$yarn" --stack npm && {
  has "--stack npm without package-lock.json says so" "no package-lock.json or npm-shrinkwrap.json"
  has "--stack npm names the yarn lockfile" "it has a yarn.lock, which npm cannot read"
  lacks "--stack npm does not blame the lockfile version" "predates npm 7"
}
rm -f "$yarn/go.mod"
run "--stack npm without a lockfile" 1 --config "$c" --repo "$lab/nolock" --stack npm && has "--stack npm, no lockfile at all" "Run 'npm install --package-lock-only' yourself"

if have npm && have node; then
  # --- npm with a lockfile ----------------------------------------------
  app=$(copy npm-app npm)
  c=$(config npm "$lab/out/npm.cdx.json" "")
  run "npm" 0 --config "$c" --repo "$app" --full && {
    has "npm: sends debug" '"name":"debug","version":"4.4.3"'
    lacks "npm: omits the dev dependency" 'is-number'
    has "npm: holds the app itself" "npm/lab-npm-app  (the inventory's own subject"
    has "npm: sends nothing" "Nothing has been sent."
    [ "$(ls -ln "$lab/out/npm.cdx.json" | cut -c1-10)" = "-rw-------" ] && ok "npm: inventory is private to the owner" || bad "npm: inventory mode"
  }
  # An application package.json without "version": npm sbom stops with
  # EINVALIDPURLTYPE, which is no lockfile mismatch (found on Gitea 1.23).
  nover=$(copy npm-app nover)
  python3 -c 'import json,sys
for f in ("package.json","package-lock.json"):
    d=json.load(open(sys.argv[1]+"/"+f)); d.pop("version",None)
    if f=="package-lock.json": d["packages"][""].pop("version",None)
    json.dump(d,open(sys.argv[1]+"/"+f,"w"),indent=2)' "$nover"
  # read from a private copy with a stand-in
  # version instead of asking the owner to edit package.json.
  run "npm without a version" 0 --config "$c" --repo "$nover" --full && {
    has "npm without a version: read with a stand-in" 'npm read a private copy with a stand-in version'
    lacks "npm without a version: the stand-in is never sent" '"version":"0.0.0-patchkeep-stand-in"'
    has "npm without a version: sends debug" '"name":"debug","version":"4.4.3"'
  }
  [ ! -e "$nover/package.json.orig" ] && cmp -s "$nover/package.json" "$nover/package.json" && ! grep -q stand-in "$nover/package.json" && ok "npm without a version: the repository is not edited" || bad "package.json was edited"
  # a lockfile whose packages do not
  # satisfy their own requirements. npm sbom refuses it (ESBOMPROBLEMS);
  # the refusal says what that means and what to do.
  invalid=$(copy npm-app invalid)
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
d["packages"]["node_modules/ms"]["version"]="1.0.0"
json.dump(d,open(f,"w"),indent=2)' "$invalid"
  run "lockfile not satisfying itself" 1 --config "$c" --repo "$invalid" && {
    has "ESBOMPROBLEMS: named" "npm ESBOMPROBLEMS"
    has "ESBOMPROBLEMS: says what to do" "or use the coding-agent prompt"
  }
  run "npm scheduled" 0 --config "$c" --repo "$app" --scheduled && {
    # One dated line and nothing else.
    [ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" = 1 ] && printf '%s\n' "$out" | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} [+-][0-9]{4} patkp-inventory: ' &&
      ok "scheduled: one dated line" || bad "scheduled: not one dated line" "$out"
    lacks "scheduled: no package names" "debug"
    has "scheduled: counts" "2 rows to send, 1 omitted"
  }
  # The previous inventory survives every refusal below.
  printf 'previous\n' >"$lab/out/npm.cdx.json"
  sed 's/"debug": "^4.3.4"/"debug": "^4.3.4", "left-pad": "^1.3.0"/' "$fixtures/npm-app/package.json" >"$app/package.json"
  run "npm stale lockfile" 1 --config "$c" --repo "$app" && has "npm: refuses a lockfile that misses a dependency" "lockfile may not match package.json"
  [ "$(cat "$lab/out/npm.cdx.json")" = previous ] && ok "npm: previous inventory kept after a refusal" || bad "npm: previous inventory replaced"
  cp "$fixtures/npm-app/package.json" "$app/package.json"
  # Tools get no secret from the environment and never go online.
  mkdir -p "$lab/shim"
  for t in npm node; do
    printf '#!/bin/sh\nenv >>"%s/shim/%s.env"\nprintf "%%s\\n" "$*" >>"%s/shim/%s.args"\nPATH="%s" exec %s "$@"\n' "$lab" "$t" "$lab" "$t" "$PATH" "$(command -v $t)" >"$lab/shim/$t"
    chmod +x "$lab/shim/$t"
  done
  set +e
  out=$(cd "$lab" && NPM_TOKEN=npm-secret-value GITHUB_TOKEN=gh-secret-value AWS_SECRET_ACCESS_KEY=aws-secret-value PATH="$lab/shim:$PATH" \
    /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$app" 2>&1); rc=$?
  set -e
  [ "$rc" = 0 ] || bad "npm with secrets in the environment: exit $rc" "$out"
  if grep -q 'secret-value' "$lab/shim/npm.env" "$lab/shim/node.env"; then bad "tools saw an environment secret"; else ok "tools see no environment secret"; fi
  if grep -v -- '--offline' "$lab/shim/npm.args" | grep -q .; then bad "npm ran without --offline" "$(cat "$lab/shim/npm.args")"; else ok "npm runs only --offline"; fi
  if grep -qE '(^| )(install|ci|exec|update)( |$)' "$lab/shim/npm.args"; then bad "npm installed something"; else ok "npm never installs"; fi
  # Inventory, token and consent files inside a Git work tree.
  if have git; then
    repo=$(copy npm-app gitrepo)
    git -C "$repo" init -q && git -C "$repo" add . && git -C "$repo" -c user.email=t@example.invalid -c user.name=t commit -qm fixture
    mkdir -p "$repo/.pk"
    printf '{"source":"00000000-0000-4000-8000-000000000099","url":"https://127.0.0.1:9","ca_file":"ca.pem","token_file":"source.token","spool_dir":"spool","input":"inventory.cdx.json","format":"","private_patterns":[],"consent_file":"consent.json"}\n' >"$repo/.pk/source.json"
    run "inventory in repo" 1 --config "$repo/.pk/source.json" --repo "$repo" && has "refuses an inventory, token or spool inside the work tree" "inside a Git work tree and not ignored"
    printf '.pk/\n' >"$repo/.gitignore"
    run "inventory ignored" 0 --config "$repo/.pk/source.json" --repo "$repo" && ok "accepts git-ignored inventory paths"
    printf 'abcdefghijklmnopqrstuvwxyz012345\n' >"$repo/.pk/source.token"; chmod 644 "$repo/.pk/source.token"
    run "token readable" 1 --config "$repo/.pk/source.json" --repo "$repo" && has "refuses a token file others can read" "chmod 600"
    chmod 600 "$repo/.pk/source.token"; git -C "$repo" add -f .pk/source.token
    run "token tracked" 1 --config "$repo/.pk/source.json" --repo "$repo" && has "refuses a token file staged in Git" "source.token is inside a Git work tree"
    lacks "never prints the token" "abcdefghijklmnopqrstuvwxyz012345"
  else
    skipped "Git work-tree checks" "git not installed"
  fi
  # A package from a private registry awaits a choice; --send refuses.
  priv=$(copy npm-app npm-private)
  sed 's#https://registry.npmjs.org/debug/#https://npm.corp.example/debug/#' "$fixtures/npm-app/package-lock.json" >"$priv/package-lock.json"
  c=$(config npmpriv "$lab/out/priv.cdx.json" "")
  run "private registry" 0 --config "$c" --repo "$priv" --full && has "private registry: held, awaiting a choice" "npm/debug  (names a registry or download location)"
  run "private registry send" 1 --config "$c" --repo "$priv" --send && {
    has "--send refuses while a choice awaits" "await a choice"
    has "--send refusal: the inventory is written, nothing sent" "The new inventory is written"
  }
  [ ! -f "$lab/cfg/npmpriv/spool/state.json" ] && ok "--send refusal spooled nothing" || bad "--send refusal spooled a run"
  # lockfile entries without "resolved" (npm's own
  # repository has hundreds) come from the configured registry. On the
  # public registry they are public; on any other they stay held, and one
  # command keeps every held name local.
  nores=$(copy npm-app nores)
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
for k,v in d["packages"].items():
    if k: v.pop("resolved",None); v.pop("integrity",None)
json.dump(d,open(f,"w"),indent=2)' "$nores"
  mkdir -p "$lab/npmhome"
  c=$(config nores "$lab/out/nores.cdx.json" "")
  set +e; out=$(cd "$lab" && HOME="$lab/npmhome" /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$nores" --full 2>&1); rc=$?; set -e
  [ "$rc" = 0 ] && lacks "no resolved, public registry: not held" "would be sent as public" || bad "no resolved, public registry: exit $rc" "$out"
  has "no resolved, public registry: sends debug" '"name":"debug","version":"4.4.3"'
  printf 'registry=https://npm.corp.example/\n' >"$nores/.npmrc"
  set +e; out=$(cd "$lab" && HOME="$lab/npmhome" /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$nores" 2>&1); rc=$?; set -e
  [ "$rc" = 1 ] && has "no resolved, private registry: held" "would be sent as public: debug" || bad "no resolved, private registry: exit $rc" "$out"
  has "held names: one step for all" "--keep-local-from $lab/cfg/nores/held-names.txt"
  [ "$(cat "$lab/cfg/nores/held-names.txt" 2>/dev/null)" = "$(printf 'npm/debug\nnpm/ms')" ] && ok "held names: written to the source's folder" || bad "held-names.txt" "$(cat "$lab/cfg/nores/held-names.txt" 2>&1)"
  "$lab/patchkeep" collect --config "$c" --keep-local-from "$lab/cfg/nores/held-names.txt" >/dev/null
  set +e; out=$(cd "$lab" && HOME="$lab/npmhome" /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$nores" --full 2>&1); rc=$?; set -e
  [ "$rc" = 0 ] && lacks "kept local in one step: debug not sent" '"name":"debug"' || bad "after --keep-local-from: exit $rc" "$out"
  # --- npm workspaces --------------------------------------------------
  mono=$(copy npm-mono mono)
  c=$(config mono "$lab/out/mono.cdx.json" "" '["@lab/*"]')
  printf 'previous\n' >"$lab/out/mono.cdx.json"
  run "workspace leak" 1 --config "$c" --repo "$mono" && has "refuses an unscoped workspace package sent as public" "would be sent as public: lab-util"
  [ "$(cat "$lab/out/mono.cdx.json")" = previous ] && ok "workspace: previous inventory kept" || bad "workspace: previous inventory replaced"
  run "workspace leak scheduled" 1 --config "$c" --repo "$mono" --scheduled && lacks "scheduled refusal names no package" "lab-util"
  c=$(config mono2 "$lab/out/mono2.cdx.json" "" '["@lab/*","lab-util"]')
  run "workspace" 0 --config "$c" --repo "$mono" --full && {
    has "workspace: keeps a workspace's production dependency npm sbom --omit dev drops" '"name":"is-number","version":"7.0.0"'
    has "workspace: says dev dependencies are included" "dev dependencies included"
    lacks "workspace: sends no workspace package" '"name":"lab-util"'
  }
  run "two stacks" 0 --config "$c" --repo "$mono" --stack npm && ok "--stack npm chooses among stacks"
  # Track on a held workspace name is the owner's choice
  # to send it; the next check must not call it a leak and ask for the
  # private pattern it already has.
  "$lab/patchkeep" collect --config "$c" --track npm/lab-util >/dev/null
  run "workspace name tracked" 0 --config "$c" --repo "$mono" && {
    lacks "tracked workspace name: not refused as a leak" "would be sent as public"
    has "tracked workspace name: listed as tracked" "npm/lab-util"
  }
  "$lab/patchkeep" collect --config "$c" --keep-local npm/lab-util >/dev/null
  # The same through Keep local in one step (no
  # private pattern), then Track of one of the kept names.
  c=$(config mono3 "$lab/out/mono3.cdx.json" "" '["@lab/*"]')
  run "workspace leak, one step" 1 --config "$c" --repo "$mono" && "$lab/patchkeep" collect --config "$c" --keep-local-from "$lab/cfg/mono3/held-names.txt" >/dev/null
  "$lab/patchkeep" collect --config "$c" --track npm/lab-util >/dev/null
  run "kept, then tracked workspace name" 0 --config "$c" --repo "$mono" && lacks "kept then tracked: not refused as a leak" "would be sent as public"
  cp "$fixtures/go-app/go.mod" "$mono/go.mod"
  run "two stacks auto" 1 --config "$c" --repo "$mono" && has "refuses two stacks without --stack" "found several stacks"
else
  skipped "npm recipes" "npm or node not installed"
fi

# --- Go from go.mod, without a build -------------------------------------
goapp=$(copy go-app go)
# Exercise module discovery without any pre-existing dependency or network.
export GOMODCACHE="$lab/modules"
python3 -I "$fixtures/seed-module.py" "$lab/proxy"
(cd "$goapp" && GOWORK=off GOSUMDB=off GOPROXY="file://$lab/proxy" GONOPROXY=none GOTOOLCHAIN=local go mod download github.com/lab-example/widget)

c=$(config gomod "$lab/out/go.json" "")
run "go modules" 0 --config "$c" --repo "$goapp" --full && {
  has "go modules: sends widget" '"name":"github.com/lab-example/widget","version":"v1.2.3"'
  has "go modules: stdlib version unknown" '"name":"stdlib","version":""'
  lacks "go modules: never names the module itself" 'lab-owner'
  lacks "go modules: never names the local replacement" 'example.internal'
  has "go modules: counts the local replacement" '"omitted_count":1'
  # go 1.26.0 without a toolchain line is no enforced floor.
  has "go modules: go line read, not enforced" 'go.mod declares Go 1.26.0, but not as an enforced minimum. Not sent'
  lacks "go modules: no declared floor sent" '"declared"'
  grep -qF '"go_mod":[{"file":"go.mod","go":"1.26.0","toolchain":false}]' "$lab/out/go.json" && ok "go modules: inventory carries the go.mod facts" || bad "go modules: go.mod facts" "$(cat "$lab/out/go.json")"
}
# a toolchain line makes the go line an enforced floor, sent as
# "declared" with the version still unknown; a commented-out one does not.
gofloor=$(copy go-app gofloor)
printf '\n// toolchain go1.27.0\n' >>"$gofloor/go.mod"
c=$(config gofloor "$lab/out/gofloor.json" "")
run "go floor commented" 0 --config "$c" --repo "$gofloor" --full && lacks "go floor: a commented toolchain line is not one" '"declared"'
printf '\ntoolchain go1.99.0\n' >>"$gofloor/go.mod"
run "go floor" 0 --config "$c" --repo "$gofloor" --full && {
  has "go floor: sent as declared, version unknown" '{"ecosystem":"golang","name":"stdlib","version":"","declared":"1.26.0"}'
  has "go floor: review says declared, not observed" 'go.mod declares at least Go 1.26.0'
  has "go floor: review names the file" 'go.mod: go "1.26.0", toolchain line; enforced'
}
cmp -s "$fixtures/go-app/go.sum" "$gofloor/go.sum" && ok "go floor: go.sum unchanged" || bad "go floor: go.sum changed"
# A repository that builds only as a workspace: its root go.mod does not
# require the module it imports; its go.work uses both.
gowork=$(copy go-app gowork)
printf 'module github.com/lab-owner/go-app\n\ngo 1.26.0\n\nrequire github.com/lab-example/widget v1.2.3\n' >"$gowork/go.mod"
printf 'go 1.26.0\n\nuse (\n\t.\n\t./util\n)\n' >"$gowork/go.work"
c=$(config gowork "$lab/out/gowork.json" "")
run "go workspace" 0 --config "$c" --repo "$gowork" --full && {
  has "go workspace: sends widget" '"name":"github.com/lab-example/widget","version":"v1.2.3"'
  lacks "go workspace: never names a workspace module" 'example.internal'
  lacks "go workspace: never names the main module" 'lab-owner'
  has "go workspace: says it read the workspace" "read as the repository's go.work workspace"
  has "go workspace: reads every used go.mod" 'util/go.mod: go'
  lacks "go workspace: no floor while a used go.mod has none" '"declared"'
}
# with a toolchain line in every used go.mod, the lowest go line.
printf 'module github.com/lab-owner/go-app\n\ngo 1.26.0\n\ntoolchain go1.26.0\n\nrequire github.com/lab-example/widget v1.2.3\n' >"$gowork/go.mod"
sed 's/^go .*/go 1.24\ntoolchain go1.26.0/' "$fixtures/go-app/util/go.mod" >"$gowork/util/go.mod"
run "go workspace floor" 0 --config "$c" --repo "$gowork" --full && {
  has "go workspace floor: the lowest go line" '{"ecosystem":"golang","name":"stdlib","version":"","declared":"1.24"}'
  has "go workspace floor: names both files" 'util/go.mod: go "1.24", toolchain line; enforced'
}
mkdir -p "$lab/shim"
printf '#!/bin/sh\nenv >>"%s/shim/go.env"\nPATH="%s" exec %s "$@"\n' "$lab" "$PATH" "$(command -v go)" >"$lab/shim/go"; chmod +x "$lab/shim/go"
set +e
out=$(cd "$lab" && GOFLAGS=-mod=mod GOPROXY=https://proxy.golang.org GOTOOLCHAIN=auto GITHUB_TOKEN=gh-secret-value PATH="$lab/shim:$PATH" \
  /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$goapp" 2>&1); rc=$?
set -e
[ "$rc" = 0 ] || bad "go with a hostile environment: exit $rc" "$out"
grep -q '^GOPROXY=off$' "$lab/shim/go.env" && ! grep -q 'proxy.golang.org' "$lab/shim/go.env" && ok "go runs with GOPROXY=off" || bad "go saw a proxy"
grep -q '^GOTOOLCHAIN=local$' "$lab/shim/go.env" && ok "go never downloads a toolchain" || bad "go toolchain not local"
grep -q -- '-mod=mod' "$lab/shim/go.env" && bad "GOFLAGS=-mod=mod reached go" || ok "caller GOFLAGS never reach go"
grep -q 'secret-value' "$lab/shim/go.env" && bad "go saw an environment secret" || ok "go sees no environment secret"
cmp -s "$fixtures/go-app/go.mod" "$goapp/go.mod" && cmp -s "$fixtures/go-app/go.sum" "$goapp/go.sum" && ok "go.mod and go.sum unchanged" || bad "go.mod or go.sum changed"
set +e; out=$(cd "$lab" && GOPRIVATE='github.com/lab-owner/*' /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$goapp" 2>&1); rc=$?; set -e
[ "$rc" = 1 ] && has "refuses GOPRIVATE patterns missing from private_patterns" "github.com/lab-owner/*" || bad "GOPRIVATE check: exit $rc" "$out"
set +e; out=$(cd "$lab" && GOPRIVATE='github.com/lab-owner/*' /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$goapp" --scheduled 2>&1); rc=$?; set -e
[ "$rc" = 1 ] && lacks "scheduled GOPRIVATE refusal names no module" "lab-owner" || bad "scheduled GOPRIVATE check: exit $rc" "$out"
c2=$(config gomod2 "$lab/out/go2.json" "" '["github.com/lab-owner/*"]')
set +e; out=$(cd "$lab" && GOPRIVATE='github.com/lab-owner/*' /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c2" --repo "$goapp" 2>&1); rc=$?; set -e
[ "$rc" = 0 ] && ok "accepts GOPRIVATE patterns the config lists" || bad "GOPRIVATE listed: exit $rc" "$out"
mkdir -p "$lab/emptycache"
set +e; out=$(cd "$lab" && GOMODCACHE="$lab/emptycache" /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$goapp" 2>&1); rc=$?; set -e
[ "$rc" = 1 ] && has "refuses when modules are not in the cache, downloads nothing" "run 'go mod download' yourself" || bad "empty module cache: exit $rc" "$out"
[ -z "$(ls -A "$lab/emptycache" 2>/dev/null | grep -v cache)" ] && ok "nothing downloaded into an empty cache" || bad "modules were downloaded" "$(ls -R "$lab/emptycache" | head)"

# --- Go from a built binary ----------------------------------------------
(cd "$goapp" && GOPROXY=off GOTOOLCHAIN=local GOFLAGS= go build -o "$lab/out/app.bin" .)
c=$(config gobin "$lab/out/app.bin" go-binary)
# The binary recipe reads the binary only, never the
# current directory (here one with a Dockerfile).
printf 'FROM scratch\n' >"$lab/Dockerfile"
run "go binary" 0 --config "$c" --full && {
  lacks "go binary: does not read the current directory" "Dockerfile"
  lacks "go binary: no npm wording" "dev dependencies"
  has "go binary: stdlib row is the toolchain" "\"name\":\"stdlib\",\"version\":\"$(go env GOVERSION | cut -d' ' -f1)\""
  has "go binary: holds the main module" "golang/github.com/lab-owner/go-app  (the inventory's own subject"
  lacks "go binary: never sends the local replacement" '"name":"example.internal'
}
rm -f "$lab/Dockerfile"
# A binary in a directory the owner cannot write
# (/usr/local/bin) is read where it is; nothing is written beside it.
chmod 555 "$lab/out"
run "go binary in a read-only directory" 0 --config "$c" && lacks "read-only binary directory: no refusal" "refused the inventory"
chmod 755 "$lab/out"
run "go binary wrong stack" 1 --config "$c" --stack npm && ok "go-binary config refuses another stack"
c=$(config notgo "$fixtures/npm-app/package.json" go-binary)
run "not a Go binary" 1 --config "$c" && has "refuses a file that is not a Go binary" "refused the inventory"

# --- an SBOM made elsewhere ----------------------------------------------
c=$(config sbom "$lab/out/image.cdx.json" "")
run "synthetic image SBOM" 0 --config "$c" --repo "$empty" --sbom "$fixtures/sbom/synthetic-image.cdx.json" --full && {
  has "image SBOM: covered ecosystems' rows only" '"components":[{"ecosystem":"golang","name":"github.com/lib/pq","version":"v1.12.3"},{"ecosystem":"golang","name":"stdlib","version":"go1.26.6"},{"ecosystem":"npm","name":"ms","version":"2.1.3"},{"ecosystem":"pypi","name":"requests","version":"2.32.3"}]'
  has "image SBOM: OS and other packages counted, not sent" "package type not monitored (covered: "
}
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n' >"$lab/stub.cdx.json"
run "empty SBOM" 1 --config "$c" --repo "$empty" --sbom "$lab/stub.cdx.json" && has "refuses an SBOM with no package of a covered ecosystem" "lists no package of a covered ecosystem"

# --- Python: uv.lock and pinned requirements.txt ---
if have python3; then
  pyuv="$lab/py-uv"
  mkdir -p "$pyuv/packages/workspace-lib"
  cat >"$pyuv/uv.lock" <<'EOF'
version = 1
requires-python = ">=3.11"

[[package]]
name = "my-py-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "Flask_Login" },
  { name = "requests" },
  { name = "workspace-lib" },
  { name = "corp-auth" },
  { name = "git-dep" },
  { name = "url-dep" },
]

[[package]]
name = "Flask_Login"
version = "0.6.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.32.2"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/requests-2.32.2.tar.gz", hash = "sha256:0000" }
wheels = [
  { url = "https://files.pythonhosted.org/packages/requests-2.32.2-py3-none-any.whl", hash = "sha256:1111" },
]

[package.metadata]
requires-dist = [{ name = "nested-dep", specifier = ">=1.0" }]

[[package.metadata.requires-dist]]
name = "nested-dep-two"
specifier = ">=2.0"

[[package]]
name = "workspace-lib"
version = "0.2.0"
source = { editable = "packages/workspace-lib" }

[[package]]
name = "corp-auth"
version = "1.0.0"
source = { registry = "https://pypi.corp.example/simple" }

[[package]]
name = "git-dep"
version = "0.4.0"
source = { git = "https://user:secret-git-tok@github.com/org/git-dep.git?rev=abc123" }

[[package]]
name = "url-dep"
version = "0.3.0"
source = { url = "https://files.corp.example/url-dep-0.3.0-py3-none-any.whl" }
EOF
  cpy=$(config pyuv "$lab/out/pyuv.cdx.json" "")
  run "uv.lock initial" 0 --config "$cpy" --repo "$pyuv" --full && {
    has "uv.lock: sends normalized flask-login" '{"ecosystem":"pypi","name":"flask-login","version":"0.6.3"}'
    has "uv.lock: sends requests 2.32.2" '{"ecosystem":"pypi","name":"requests","version":"2.32.2"}'
    has "uv.lock: holds root subject" "pypi/my-py-app  (the inventory's own subject"
    has "uv.lock: holds editable workspace-lib" "pypi/workspace-lib  (names a registry or download location)"
    has "uv.lock: holds custom registry corp-auth" "pypi/corp-auth  (names a registry or download location)"
    has "uv.lock: holds git-dep" "pypi/git-dep  (names a registry or download location)"
    has "uv.lock: holds url-dep" "pypi/url-dep  (names a registry or download location)"
    lacks "uv.lock: never sends nested metadata requires-dist" "nested-dep"
    lacks "uv.lock: never sends workspace-lib" '"name":"workspace-lib"'
    lacks "uv.lock: never sends corp-auth" '"name":"corp-auth"'
    lacks "uv.lock: never sends git-dep" '"name":"git-dep"'
    lacks "uv.lock: never sends url-dep" '"name":"url-dep"'
    lacks "uv.lock: strips embedded VCS credentials" "secret-git-tok"
  }
  ! grep -q 'secret-git-tok' "$lab/out/pyuv.cdx.json" && ok "uv.lock: inventory strips embedded VCS credentials" || bad "uv.lock: credential leaked into inventory"
  # Pin change between two runs updates review and projected JSON.
  sed 's/2\.32\.2/2.32.3/g' "$pyuv/uv.lock" >"$pyuv/uv.lock.new" && mv "$pyuv/uv.lock.new" "$pyuv/uv.lock"
  run "uv.lock pin change" 0 --config "$cpy" --repo "$pyuv" --full && {
    has "uv.lock pin change: sends updated requests 2.32.3" '{"ecosystem":"pypi","name":"requests","version":"2.32.3"}'
    lacks "uv.lock pin change: old 2.32.2 gone" '2.32.2'
  }
  # --send refuses while held dependencies await choice; after --keep-local-held, --scheduled prints counts only.
  run "uv.lock --send while held" 1 --config "$cpy" --repo "$pyuv" --send && has "uv.lock: --send refuses while held items await choice" "await a choice"
  "$lab/patchkeep" collect --config "$cpy" --keep-local-held >/dev/null
  run "uv.lock scheduled" 0 --config "$cpy" --repo "$pyuv" --scheduled && {
    has "uv.lock scheduled: counts only" "2 rows to send, 5 omitted"
    lacks "uv.lock scheduled: no package names" "requests"
  }
  # Prefer uv.lock over requirements.txt when both exist in the same folder.
  printf 'streamlit>=1.38.0\n' >"$pyuv/requirements.txt"
  run "uv.lock preferred over requirements.txt" 0 --config "$cpy" --repo "$pyuv" && ok "auto prefers uv.lock over requirements.txt"
  rm -f "$pyuv/requirements.txt"
  # Multi-stack (package-lock.json + uv.lock): auto asks for --stack, --stack python succeeds.
  cp "$fixtures/npm-app/package-lock.json" "$pyuv/package-lock.json"
  run "python + npm multi-stack auto" 1 --config "$cpy" --repo "$pyuv" && has "multi-stack asks for --stack" "found several stacks"
  run "python + npm --stack python" 0 --config "$cpy" --repo "$pyuv" --stack python && ok "--stack python succeeds in multi-stack repo"
  rm -f "$pyuv/package-lock.json"

  # Pinned requirements.txt initial run + pin change + markers/hashes/-r/direct-URL/VCS/editable/local path.
  pyreq="$lab/py-req"
  mkdir -p "$pyreq/reqs" "$pyreq/wheels" "$pyreq/local-edit"
  cat >"$pyreq/reqs/base.txt" <<'EOF'
# Base pins
urllib3===2.2.3
EOF
  cat >"$pyreq/requirements.txt" <<'EOF'
# Comments and continuations
-r reqs/base.txt
requests[security]==2.32.2 ; python_version >= "3.8" \
    --hash=sha256:abcdef0123456789  # inline comment
Flask_Login == 0.6.3
direct-pkg @ https://example.com/direct_pkg-1.0.0-py3-none-any.whl
file-pkg @ file:///tmp/local_pkg
git+https://github.com/org/vcs-pkg.git@v1.0#egg=vcs_pkg
-e ./local-edit
./wheels/local-1.0.0-py3-none-any.whl
EOF
  creq=$(config pyreq "$lab/out/pyreq.cdx.json" "")
  run "requirements.txt pinned" 0 --config "$creq" --repo "$pyreq" --full && {
    has "req: sends requests 2.32.2" '{"ecosystem":"pypi","name":"requests","version":"2.32.2"}'
    has "req: sends normalized flask-login" '{"ecosystem":"pypi","name":"flask-login","version":"0.6.3"}'
    has "req: sends -r included urllib3" '{"ecosystem":"pypi","name":"urllib3","version":"2.2.3"}'
    has "req: holds direct-pkg" "pypi/direct-pkg  (names a registry or download location)"
    has "req: holds file-pkg" "pypi/file-pkg  (names a registry or download location)"
    has "req: holds vcs-pkg" "pypi/vcs-pkg  (names a registry or download location)"
    has "req: counts unnamed editable/local path in omitted" "2  no package URL"
    lacks "req: never sends direct-pkg" '"name":"direct-pkg"'
    lacks "req: never sends file-pkg" '"name":"file-pkg"'
    lacks "req: never sends vcs-pkg" '"name":"vcs-pkg"'
    lacks "req: never leaks local-edit path" "local-edit"
  }
  sed 's/2\.32\.2/2.32.3/' "$pyreq/requirements.txt" >"$pyreq/requirements.txt.new" && mv "$pyreq/requirements.txt.new" "$pyreq/requirements.txt"
  run "requirements.txt pin change" 0 --config "$creq" --repo "$pyreq" --full && {
    has "req pin change: sends 2.32.3" '{"ecosystem":"pypi","name":"requests","version":"2.32.3"}'
    lacks "req pin change: old 2.32.2 gone" '2.32.2'
  }
  # Non-PyPI --index-url / --extra-index-url holds packages local.
  pyidx="$lab/py-idx"
  mkdir -p "$pyidx"
  cat >"$pyidx/requirements.txt" <<'EOF'
--index-url https://pypi.org/simple
--extra-index-url https://pypi.corp.example/simple
private-helper==1.2.3
EOF
  cidx=$(config pyidx "$lab/out/pyidx.cdx.json" "")
  run "requirements.txt extra-index-url" 0 --config "$cidx" --repo "$pyidx" --full && {
    has "extra-index-url: holds private-helper local" "pypi/private-helper  (names a registry or download location)"
    lacks "extra-index-url: never sends private-helper as public" '"name":"private-helper"'
  }

  # Unpinned requirements.txt + malformed/escape refusals preserve prior inventory untouched.
  pybad="$lab/py-bad"
  mkdir -p "$pybad/reqs"
  cbad=$(config pybad "$lab/out/pybad.cdx.json" "")
  for bad_case in \
    "range-ge|streamlit>=1.38.0" \
    "range-tilde|flask~=3.0" \
    "bare-pkg|django" \
    "wildcard-pin|numpy==1.2.*" \
    "compound-range|requests>=2.0,<3.0"
  do
    bname=${bad_case%%|*} bspec=${bad_case#*|}
    printf 'previous-py-inventory\n' >"$lab/out/pybad.cdx.json"
    printf '%s\n' "$bspec" >"$pybad/requirements.txt"
    run "unpinned $bname" 1 --config "$cbad" --repo "$pybad" && {
      has "unpinned $bname: actionable hint" "Use uv.lock, pin exact == versions"
      has "unpinned $bname: clarifies pip freeze" "pip freeze > requirements.txt"
      has "unpinned $bname: mentions SBOM option" "CycloneDX SBOM"
    }
    [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "unpinned $bname: prior inventory preserved" || bad "unpinned $bname: prior inventory overwritten"
  done
  run "unpinned scheduled" 1 --config "$cbad" --repo "$pybad" --scheduled && lacks "unpinned scheduled: no package names" "requests"

  # Path traversal, symlink escape, include cycle, and malformed/partial files preserve prior inventory.
  printf 'previous-py-inventory\n' >"$lab/out/pybad.cdx.json"
  printf -- '-r ../../etc/passwd\n' >"$pybad/requirements.txt"
  run "req path traversal" 1 --config "$cbad" --repo "$pybad" && has "req traversal: refused" "escapes the repository"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req traversal: prior inventory preserved" || bad "req traversal: prior inventory overwritten"

  printf 'requests==2.32.3\n' >"$lab/outside-secret.txt"
  ln -s "$lab/outside-secret.txt" "$pybad/reqs/escape.txt"
  printf -- '-r reqs/escape.txt\n' >"$pybad/requirements.txt"
  run "req symlink escape" 1 --config "$cbad" --repo "$pybad" && has "req symlink escape: refused" "escapes the repository"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req symlink escape: prior inventory preserved" || bad "req symlink escape: prior inventory overwritten"

  printf -- '-r b.txt\n' >"$pybad/reqs/a.txt"
  printf -- '-r a.txt\n' >"$pybad/reqs/b.txt"
  printf -- '-r reqs/a.txt\n' >"$pybad/requirements.txt"
  run "req include cycle" 1 --config "$cbad" --repo "$pybad" && has "req include cycle: refused" "forms a cycle"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req include cycle: prior inventory preserved" || bad "req include cycle: prior inventory overwritten"

  printf 'requests==2.32.3\nbroken[extra\n' >"$pybad/requirements.txt"
  run "req partial parse" 1 --config "$cbad" --repo "$pybad" && has "req partial parse: refused" "could not parse Python requirements.txt"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req partial parse: prior inventory preserved" || bad "req partial parse: prior inventory overwritten"

  # Root requirements.txt symlink escape + credential redaction on malformed URLs.
  ln -sf "$lab/outside-secret.txt" "$pybad/requirements.txt"
  run "req root symlink escape" 1 --config "$cbad" --repo "$pybad" && has "req root symlink escape: refused" "escapes repository"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req root symlink escape: prior inventory preserved" || bad "req root symlink escape: prior inventory overwritten"
  rm -f "$pybad/requirements.txt"

  printf 'pkg @ https://user:SECRET_PORT@host:badport/pkg.whl\n' >"$pybad/requirements.txt"
  run "req malformed port credential redaction" 1 --config "$cbad" --repo "$pybad" && {
    has "req malformed port: refused cleanly" "malformed URL"
    lacks "req malformed port: redacts SECRET_PORT" "SECRET_PORT"
  }
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req malformed port: prior inventory preserved" || bad "req malformed port: prior inventory overwritten"

  printf 'pkg[bad extra] @ https://user:SECRET_EXT@private.corp/pkg.whl\n' >"$pybad/requirements.txt"
  run "req invalid extras credential redaction" 1 --config "$cbad" --repo "$pybad" && {
    has "req invalid extras: refused cleanly" "invalid extras"
    lacks "req invalid extras: redacts SECRET_EXT" "SECRET_EXT"
  }
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req invalid extras: prior inventory preserved" || bad "req invalid extras: prior inventory overwritten"

  # Direct requirement with signed URL query + fragment strips signature from saved inventory and stderr while holding local.
  pysig="$lab/py-sig"
  mkdir -p "$pysig"
  printf 'direct-sig @ https://artifacts.corp.example/pkg-1.0.0.whl?X-Amz-Signature=SYNTH_SIG_MARKER#frag\n' >"$pysig/requirements.txt"
  csig=$(config pysig "$lab/out/pysig.cdx.json" "")
  run "req direct signed URL" 0 --config "$csig" --repo "$pysig" --full && {
    has "req signed URL: held local" "pypi/direct-sig  (names a registry or download location)"
    lacks "req signed URL: strips query/fragment from output" "SYNTH_SIG_MARKER"
  }
  ! grep -q 'SYNTH_SIG_MARKER' "$lab/out/pysig.cdx.json" && ! grep -q '#frag' "$lab/out/pysig.cdx.json" && ok "req signed URL: signature query and fragment stripped from inventory" || bad "req signed URL: query or fragment leaked into inventory"
  printf 'bad-sig[bad extra] @ https://artifacts.corp.example/pkg-1.0.0.whl?X-Amz-Signature=SYNTH_SIG_MARKER#frag\n' >"$pybad/requirements.txt"
  run "req invalid extras signed URL redaction" 1 --config "$cbad" --repo "$pybad" && {
    has "req invalid extras signed URL: refused cleanly" "invalid extras"
    lacks "req invalid extras signed URL: strips query marker from stderr" "SYNTH_SIG_MARKER"
  }
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "req invalid extras signed URL: prior inventory preserved" || bad "req invalid extras signed URL: prior inventory overwritten"
  rm -f "$pybad/requirements.txt"

  # Root uv.lock symlink escape.
  printf 'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\nsource = { registry = "https://pypi.org/simple" }\n' >"$lab/outside-uv.lock"
  ln -sf "$lab/outside-uv.lock" "$pybad/uv.lock"
  run "uv.lock root symlink escape" 1 --config "$cbad" --repo "$pybad" && has "uv.lock root symlink escape: refused" "escapes repository"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock root symlink escape: prior inventory preserved" || bad "uv.lock root symlink escape: prior inventory overwritten"
  rm -f "$pybad/uv.lock"

  # Out-of-order [package.metadata] subtables across multiple [[package]] entries.
  pymeta="$lab/py-meta"
  mkdir -p "$pymeta"
  cat >"$pymeta/uv.lock" <<'EOF'
version = 1

[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[package.metadata]
requires-dist = [{ name = "beta" }]

[[package]]
name = "beta"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[package.metadata.requires-dev]
dev = [{ name = "pytest" }]

[package.metadata]
requires-dist = []
EOF
  cmeta=$(config pymeta "$lab/out/pymeta.cdx.json" "")
  run "uv.lock out-of-order subtables" 0 --config "$cmeta" --repo "$pymeta" --full && {
    has "uv.lock out-of-order subtables: sends alpha" '{"ecosystem":"pypi","name":"alpha","version":"1.0.0"}'
    has "uv.lock out-of-order subtables: sends beta" '{"ecosystem":"pypi","name":"beta","version":"2.0.0"}'
  }

  printf 'version = 1\n\n[[package]]\nname = "requests"\nsource = { registry = "https://pypi.org/simple"\n' >"$pybad/uv.lock"
  run "uv.lock truncated" 1 --config "$cbad" --repo "$pybad" && has "uv.lock truncated: refused" "could not parse Python uv.lock"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock truncated: prior inventory preserved" || bad "uv.lock truncated: prior inventory overwritten"

  printf 'version = 1\n\n[[package]]\nname = "requests"\nsource = { registry = "https://pypi.org/simple" }\n' >"$pybad/uv.lock"
  run "uv.lock missing version" 1 --config "$cbad" --repo "$pybad" && has "uv.lock missing version: refused" "missing valid version"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock missing version: prior inventory preserved" || bad "uv.lock missing version: prior inventory overwritten"

  printf 'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n' >"$pybad/uv.lock"
  run "uv.lock missing source" 1 --config "$cbad" --repo "$pybad" && has "uv.lock missing source: refused" "missing required source"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock missing source: prior inventory preserved" || bad "uv.lock missing source: prior inventory overwritten"

  # Valid-TOML partial uv.lock: root declares 2 dependencies, only 1 [[package]] block present -> refuse & preserve prior inventory.
  cat >"$pybad/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests" },
  { name = "urllib3" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
EOF
  run "uv.lock missing declared dependency package" 1 --config "$cbad" --repo "$pybad" && has "uv.lock missing dep: refused" "has no [[package]] record"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock missing dep: prior inventory preserved" || bad "uv.lock missing dep: prior inventory overwritten"
  rm -f "$pybad/uv.lock"

  # Marker-qualified two-version uv.lock: complete succeeds with both versions; omitting second version or mismatching source refuses and preserves prior inventory.
  pytwo="$lab/py-uv-two"
  mkdir -p "$pytwo"
  cat >"$pytwo/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://PyPI.org/simple/" }, marker = "python_version < '3.12'" },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" }, marker = "python_version >= '3.12'" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
EOF
  ctwo=$(config pytwo "$lab/out/pytwo.cdx.json" "")
  run "uv.lock two-version marker-qualified complete" 0 --config "$ctwo" --repo "$pytwo" --full && {
    has "uv.lock two-version: sends 2.32.3" '{"ecosystem":"pypi","name":"requests","version":"2.32.3"}'
    has "uv.lock two-version: sends 2.32.4" '{"ecosystem":"pypi","name":"requests","version":"2.32.4"}'
  }

  cat >"$pybad/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" }, marker = "python_version < '3.12'" },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" }, marker = "python_version >= '3.12'" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
EOF
  run "uv.lock omitted second version" 1 --config "$cbad" --repo "$pybad" && has "uv.lock omitted second version: refused" "has no [[package]] record"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock omitted second version: prior inventory preserved" || bad "uv.lock omitted second version: prior inventory overwritten"

  cat >"$pybad/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.corp.example/simple" } },
]

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
EOF
  run "uv.lock source mismatch on same name/version" 1 --config "$cbad" --repo "$pybad" && has "uv.lock source mismatch: refused" "has no [[package]] record"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock source mismatch: prior inventory preserved" || bad "uv.lock source mismatch: prior inventory overwritten"

  # Same Git repo/package/version with mismatched commit fragment fails closed without leaking SHA, query, or credentials.
  cat >"$pybad/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "private-lib", version = "0.1.0", source = { git = "https://user:topsecret@github.com/org/private-lib.git?token=qsecret#aaaaaaa1111111" } },
]

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://github.com/org/private-lib.git#bbbbbbb2222222" }
EOF
  run "uv.lock git fragment commit mismatch" 1 --config "$cbad" --repo "$pybad" && {
    has "uv.lock git fragment mismatch: refused" "has no [[package]] record"
    lacks "uv.lock git fragment mismatch: stderr hides commit A" "aaaaaaa1111111"
    lacks "uv.lock git fragment mismatch: stderr hides commit B" "bbbbbbb2222222"
    lacks "uv.lock git fragment mismatch: stderr hides query secret" "qsecret"
    lacks "uv.lock git fragment mismatch: stderr hides credential" "topsecret"
  }
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock git fragment mismatch: prior inventory preserved" || bad "uv.lock git fragment mismatch: prior inventory overwritten"

  # Same Git repo/package/version with mismatched ?rev= fails closed without leaking SHA.
  cat >"$pybad/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "private-lib", version = "0.1.0", source = { git = "https://github.com/org/private-lib.git?rev=aaaaaaa1111111" } },
]

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://github.com/org/private-lib.git?rev=bbbbbbb2222222" }
EOF
  run "uv.lock git rev query mismatch" 1 --config "$cbad" --repo "$pybad" && {
    has "uv.lock git rev mismatch: refused" "has no [[package]] record"
    lacks "uv.lock git rev mismatch: stderr hides commit A" "aaaaaaa1111111"
    lacks "uv.lock git rev mismatch: stderr hides commit B" "bbbbbbb2222222"
  }
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "uv.lock git rev mismatch: prior inventory preserved" || bad "uv.lock git rev mismatch: prior inventory overwritten"
  rm -f "$pybad/uv.lock"

  # Matching Git commit with credentials + auth query on one side succeeds while stripping credentials, query, and fragment from emitted inventory.
  pygit="$lab/py-uv-git"
  mkdir -p "$pygit"
  cat >"$pygit/uv.lock" <<'EOF'
version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "private-lib", version = "0.1.0", source = { git = "https://user:topsecret@github.com/org/private-lib.git?token=qsecret#AAAAAAA1111111" } },
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" } },
]

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://github.com/org/private-lib.git#aaaaaaa1111111" }

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
EOF
  cgit=$(config pygit "$lab/out/pygit.cdx.json" "")
  run "uv.lock git commit match strips secrets and fragment" 0 --config "$cgit" --repo "$pygit" --full && {
    has "uv.lock git match: holds private-lib" "pypi/private-lib  (names a registry or download location)"
    has "uv.lock git match: sends requests" '{"ecosystem":"pypi","name":"requests","version":"2.32.3"}'
    lacks "uv.lock git match: stdout hides credential" "topsecret"
    lacks "uv.lock git match: stdout hides query secret" "qsecret"
    lacks "uv.lock git match: stdout hides fragment" "aaaaaaa1111111"
  }
  ! grep -qiE 'topsecret|qsecret|aaaaaaa1111111' "$lab/out/pygit.cdx.json" && ok "uv.lock git match: inventory omits credentials, query, and fragment" || bad "uv.lock git match: secret or fragment leaked into inventory"

  printf '[[package]]\nname = "requests"\nversion = "2.32.3"\n' >"$pybad/poetry.lock"
  run "poetry.lock hint only" 1 --config "$cbad" --repo "$pybad" && has "poetry.lock: refused cleanly" "not natively parsed"
  [ "$(cat "$lab/out/pybad.cdx.json")" = "previous-py-inventory" ] && ok "poetry.lock: prior inventory preserved" || bad "poetry.lock: prior inventory overwritten"

  # monorepo root with lockfiles in subdirectories lists candidate folders,
  # even when a root workspace package.json exists without a root lockfile.
  monosub="$lab/mono-subdirs"; mkdir -p "$monosub/backend" "$monosub/worker" "$monosub/node_modules/ignored"
  printf '{}\n' >"$monosub/backend/package-lock.json"
  printf 'requests==2.32.3\n' >"$monosub/worker/requirements.txt"
  printf '{}\n' >"$monosub/node_modules/ignored/package-lock.json"
  run "monorepo subdirectory hint" 1 --config "$cbad" --repo "$monosub" && {
    has "monorepo: lists backend npm" "./backend (npm)"
    has "monorepo: lists worker python" "./worker (python)"
    lacks "monorepo: skips node_modules" "node_modules"
  }
  run "monorepo scheduled omits child dir names" 1 --config "$cbad" --repo "$monosub" --scheduled && {
    lacks "monorepo scheduled: omits backend" "backend"
    lacks "monorepo scheduled: omits worker" "worker"
  }
  printf '{"name":"root-ws","private":true,"workspaces":["backend"]}\n' >"$monosub/package.json"
  run "monorepo root workspace package.json still lists children" 1 --config "$cbad" --repo "$monosub" && {
    has "monorepo workspace: lists backend npm" "./backend (npm)"
    has "monorepo workspace: lists worker python" "./worker (python)"
  }

  # valid lockfile-only npm repo still works, while unusable stray
  # package-lock.json without package.json alongside Cargo.lock reports cleanly.
  if have npm && have node; then
    lockonly="$lab/lockonly-npm"; mkdir -p "$lockonly"
    cp "$root/scripts/testdata/inventory/npm-app/package-lock.json" "$lockonly/package-lock.json"
    clockonly=$(config lockonly "$lab/out/lockonly.cdx.json" "")
    run "lockfile-only npm still succeeds" 0 --config "$clockonly" --repo "$lockonly" && {
      has "lockfile-only npm: previews debug" "npm/debug"
      has "lockfile-only npm: previews ms" "npm/ms"
    }
    stray="$lab/stray-rust"; mkdir -p "$stray"
    printf '{"name":"example-app","lockfileVersion":3,"requires":true,"packages":{}}\n' >"$stray/package-lock.json"
    printf 'version = 3\n' >"$stray/Cargo.lock"
    run "stray package-lock without package.json" 1 --config "$cbad" --repo "$stray" && {
      has "stray lockfile: names missing package.json" "without package.json"
      has "stray lockfile: notes Cargo.lock" "Cargo.lock"
      lacks "stray lockfile: no misleading EINVALIDPURLTYPE" "EINVALIDPURLTYPE"
    }
  fi

  # npm 9.2.0 and npm 10.1.0 (both lack `npm sbom`, added in
  # npm 10.2.0) fall back to offline python3 package-lock.json v2/v3 extraction
  # without failing or printing an empty "npm said:" message.
  for _oldver in 9.2.0 10.1.0; do
    oldnpm="$lab/old-npm-$_oldver"; mkdir -p "$oldnpm"
    cat >"$oldnpm/npm" <<EOF
#!/bin/sh
case "\$*" in *--version*) echo "$_oldver"; exit 0 ;; esac
echo 'Unknown command: "sbom"'
exit 1
EOF
    chmod +x "$oldnpm/npm"
    coldnpm=$(config "oldnpm-$_oldver" "$lab/out/oldnpm-$_oldver.cdx.json" "")
    old_path="$PATH"
    PATH="$oldnpm:$PATH"
    run "npm $_oldver falls back to offline package-lock.json" 0 --config "$coldnpm" --repo "$root/scripts/testdata/inventory/npm-app" --full && {
      has "npm $_oldver fallback: reads package-lock.json offline" "read directly from package-lock.json offline"
      has "npm $_oldver fallback: sends debug" '{"ecosystem":"npm","name":"debug","version":'
      has "npm $_oldver fallback: sends ms" '{"ecosystem":"npm","name":"ms","version":'
      lacks "npm $_oldver fallback: no empty npm said" "npm said:"
    }
    PATH="$old_path"
  done
else
  skipped "python recipes" "python3 not installed"
fi

# --- host: the operating system's installed packages -------
# Shims stand in for uname, dpkg-query, apt-cache, dpkg, apk, rpm, brew and
# sw_vers: they print the hand-made fixtures of fixtures/host (built from
# Ubuntu's own advisory archive; no Ubuntu machine was used)
# and record their arguments and environment. dpkg --compare-versions is
# replayed from ordered fixture version pairs.
hostfx="$root/fixtures/host/ubuntu-22.04-nginx"
if have python3; then
  hs="$lab/hostshim"; mkdir -p "$hs"
  hostshim() { # name body
    printf '#!/bin/sh\nenv >>"%s/%s.env"\nprintf "%%s\\n" "$*" >>"%s/%s.args"\n%s\n' "$hs" "$1" "$hs" "$1" "$2" >"$hs/$1"; chmod +x "$hs/$1"
  }
  # The helper clears the tools' environment, so each shim reads the
  # fixture it prints from a file hrun writes.
  hostshim uname 'case "$1" in -r) echo 5.15.0-203-generic ;; *) cat "'"$hs"'/uname.src" ;; esac'
  hostshim dpkg-query 'case "$*" in *-W*) cat "$(cat "'"$hs"'/dpkg.src")" ;; *) exit 2 ;; esac'
  hostshim apt-cache '[ "$1" = policy ] || exit 2; if [ $# = 1 ]; then cat "$(cat "'"$hs"'/aptg.src")"; else cat "$(cat "'"$hs"'/aptp.src")"; fi'
  hostshim dpkg '[ "$1" = --print-architecture ] && { echo amd64; exit 0; }
[ "$1" = --compare-versions ] && [ "$3" = lt ] || exit 2
grep -Fxq -- "$2 $4" "'"$hostfx"'/older-versions.txt"'
  # The two columns in older-versions.txt are older and newer versions
  # within one package. Each shim accepts only the fixture inputs it uses.
  alpfx="$root/fixtures/host/alpine-3.22-nginx" rpmfx="$root/fixtures/host/rocky-9.4" brewfx="$root/fixtures/host/macos-homebrew"
  hostshim apk 'case "$*" in "--no-network policy "*) cat "$(cat "'"$hs"'/apkp.src")" ;;
  "version -t "*) if [ "$3" = "$4" ]; then echo "="
     elif grep -Fxq -- "$3 $4" "'"$alpfx"'/older-versions.txt"; then echo "<"
     elif grep -Fxq -- "$4 $3" "'"$alpfx"'/older-versions.txt"; then echo ">"
     else echo "?"; fi ;;
  *) exit 2 ;; esac'
  hostshim rpm 'case "$*" in "-qa --qf "*) cat "'"$rpmfx"'/rpm-qa.txt" ;; -qa) cut -f1 "'"$rpmfx"'/rpm-qa.txt" ;; *) exit 2 ;; esac'
  hostshim sw_vers 'case "$1" in -productVersion) echo 15.7.2 ;; -buildVersion) echo 24G325 ;; esac'
  hostshim brew 'case "$*" in --cellar) echo "'"$brewfx"'/Cellar" ;; --caskroom) echo "'"$brewfx"'/Caskroom" ;;
  *--formula*) cat "'"$brewfx"'/brew-list-formula.txt" ;; *--cask*) cat "'"$brewfx"'/brew-list-cask.txt" ;; *) exit 2 ;; esac'
  # Ubuntu's /bin/sh is dash: the host cases run under it when it is here.
  hsh=/bin/sh
  [ -x /bin/dash ] && hsh=/bin/dash
  hrun() { # name want args... (Linux by default)
    name=$1 want=$2; shift 2
    printf '%s\n' "${PK_UNAME:-Linux}" >"$hs/uname.src"
    printf '%s\n' "${PK_DPKG:-$hostfx/dpkg-query.txt}" >"$hs/dpkg.src"
    printf '%s\n' "${PK_APTG:-$hostfx/apt-policy.txt}" >"$hs/aptg.src"
    printf '%s\n' "${PK_APTP:-$hostfx/apt-policy-packages.txt}" >"$hs/aptp.src"
    printf '%s\n' "${PK_APKP:-$alpfx/apk-policy.txt}" >"$hs/apkp.src"
    set +e
    out=$(cd "$lab" && NPM_TOKEN=npm-secret-value AWS_SECRET_ACCESS_KEY=aws-secret-value PATCHKEEP_OS_RELEASE="${PK_OSREL:-$hostfx/os-release}" \
      PATCHKEEP_APK_DB="${PK_APKDB:-$alpfx/installed}" PATH="$hs:$PATH" $hsh "$helper" --collector "$lab/patchkeep" "$@" 2>&1)
    rc=$?
    set -e
    # Some shells keep an assignment written before a function call.
    unset PK_UNAME PK_DPKG PK_APTG PK_APTP PK_OSREL PK_APKP PK_APKDB
    [ "$rc" = "$want" ] && return 0
    bad "$name: exit $rc, want $want" "$out"; return 1
  }
  c=$(config host "$lab/out/host.cdx.json" "")
  hrun "host ubuntu" 0 --config "$c" --stack host --full && {
    # (3) libssl3 and openssl are sent as their source, openssl.
    has "host: sends openssl as its source package" '{"ecosystem":"deb-ubuntu-22.04","name":"openssl","version":"3.0.2-0ubuntu1.29"}'
    lacks "host: never sends a binary name for a library" '"name":"libssl3"'
    # (6) nginx from Ubuntu's archive at its release version is sent.
    has "host: sends Ubuntu's nginx at the release version" '{"ecosystem":"deb-ubuntu-22.04","name":"nginx","version":"1.18.0-6ubuntu14"}'
    has "host: a superseded version only dpkg remembers is inferred as Ubuntu's" '{"ecosystem":"deb-ubuntu-22.04","name":"nginx","version":"1.18.0-6ubuntu14.1"}'
    has "host: a held package (hi) is installed" '"name":"glibc"'
    # (1) another publisher's package is listed, never sent.
    has "host: docker-ce from Docker's repository is listed, not sent" 'deb-ubuntu-22.04/docker-ce 5:27.3.1-1~ubuntu.22.04~jammy  (installed from another publisher; not covered)'
    has "host: a local .deb no source offers is origin unknown" 'deb-ubuntu-22.04/example-metrics-exporter 1.4.2  (origin unknown; not covered)'
    has "host: backports are listed, not sent" 'deb-ubuntu-22.04/cockpit 300-1~bpo22.04.1  (installed from the distribution'"'"'s backports; not covered)'
    lacks "host: never sends docker-ce" '"name":"docker-ce"'
    lacks "host: a removed package (rc) is not installed" 'apache2'
    has "host: says what it cannot see" 'This scan cannot see: software not installed by the package manager'
    has "host: reports running kernel and reboot state" 'Host runtime sent with inventory: running kernel 5.15.0-203-generic (reboot required: no).'
    has "host: sends host_runtime in wire payload" '"host_runtime":{"running_kernel":"5.15.0-203-generic","reboot_required":false}'
    has "host: states each origin's count" 'from another publisher, 1 from backports, 1 of unknown origin'
    grep -q '"purl":"pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.29?arch=amd64&distro=ubuntu-22.04&upstream=openssl%403.0.2-0ubuntu1.29"' "$lab/out/host.cdx.json" &&
      ok "host: the inventory is CycloneDX with the source in upstream" || bad "host: purl form" "$(head -c 600 "$lab/out/host.cdx.json")"
  }
  # dpkg writes libssl3:amd64; apt names it libssl3: the two are joined.
  grep -q '"purl":"pkg:deb/ubuntu/libc6@' "$lab/out/host.cdx.json" && grep -q '"name":"libc6","version":"[^"]*","purl":"[^"]*","properties":\[{"name":"patchkeep:deb:origin","value":"distribution"}' "$lab/out/host.cdx.json" &&
    ok "host: a native architecture qualifier joins apt's name" || bad "host: native qualifier join" "$(grep -o '"name":"libc6"[^]]*' "$lab/out/host.cdx.json" | head -2)"
  grep -q 'secret-value' "$hs/dpkg-query.env" "$hs/apt-cache.env" && bad "host tools saw an environment secret" || ok "host tools see no environment secret"
  grep -vqx -e 'policy' -e 'policy .*' "$hs/apt-cache.args" && bad "apt-cache ran something other than policy" "$(sort -u "$hs/apt-cache.args")" || ok "apt-cache runs policy only (no update, no install)"
  hrun "host scheduled" 0 --config "$c" --stack host --scheduled && {
    lacks "host scheduled: no package names" 'openssl'
    lacks "host scheduled: no running kernel" '5.15.0-203'
    has "host scheduled: counts" 'rows to send'
  }
  # nginx installed from nginx.org's repository, which apt still lists.
  sed 's/^ii 	nginx	1.18.0-6ubuntu14	amd64	nginx	1.18.0-6ubuntu14$/ii 	nginx	1.26.2-1~jammy	amd64	nginx	1.26.2-1~jammy/' "$hostfx/dpkg-query.txt" >"$lab/dpkg-ngx.txt"
  { printf 'nginx:\n  Installed: 1.26.2-1~jammy\n  Candidate: 1.26.2-1~jammy\n  Version table:\n *** 1.26.2-1~jammy 500\n        500 http://nginx.org/packages/ubuntu jammy/nginx amd64 Packages\n        100 /var/lib/dpkg/status\n     1.18.0-6ubuntu14.4 500\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n'
    awk '/^nginx:$/{skip=1;next} /^[^ ].*:$/{skip=0} !skip' "$hostfx/apt-policy-packages.txt"; } >"$lab/aptp-ngx.txt"
  { cat "$hostfx/apt-policy.txt" | sed '/^Pinned packages:/d'
    printf ' 500 http://nginx.org/packages/ubuntu jammy/nginx amd64 Packages\n     release v=,o=nginx,a=stable,n=jammy,l=nginx,c=nginx,b=amd64\n     origin nginx.org\nPinned packages:\n'; } >"$lab/aptg-ngx.txt"
  PK_DPKG="$lab/dpkg-ngx.txt" PK_APTP="$lab/aptp-ngx.txt" PK_APTG="$lab/aptg-ngx.txt" hrun "nginx.org nginx" 0 --config "$c" --stack host --full && {
    has "nginx.org's nginx: listed as another publisher's" 'deb-ubuntu-22.04/nginx 1.26.2-1~jammy  (installed from another publisher; not covered)'
    lacks "nginx.org's nginx: never sent as Ubuntu's" '"name":"nginx","version":"1.26.2-1~jammy"'
  }
  # A phased Ubuntu update listed after nginx.org's installed version: the
  # Ubuntu source belongs to the phased version, not to the installed one.
  { printf 'nginx:\n  Installed: 1.26.2-1~jammy\n  Candidate: 1.26.2-1~jammy\n  Version table:\n *** 1.26.2-1~jammy 500\n        500 http://nginx.org/packages/ubuntu jammy/nginx amd64 Packages\n        100 /var/lib/dpkg/status\n     1.18.0-6ubuntu14.4 500 (phased 20%%)\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n'
    awk '/^nginx:$/{skip=1;next} /^[^ ].*:$/{skip=0} !skip' "$hostfx/apt-policy-packages.txt"; } >"$lab/aptp-phased.txt"
  PK_DPKG="$lab/dpkg-ngx.txt" PK_APTP="$lab/aptp-phased.txt" PK_APTG="$lab/aptg-ngx.txt" hrun "phased Ubuntu version" 0 --config "$c" --stack host --full && {
    has "phased: nginx.org's nginx still another publisher's" 'deb-ubuntu-22.04/nginx 1.26.2-1~jammy  (installed from another publisher; not covered)'
    lacks "phased: never sent" '"name":"nginx","version":"1.26.2-1~jammy"'
  }
  # A line the parser does not know inside a block: that package is not
  # trusted (here a pin line in nginx-core's block).
  awk '{print} /^nginx-core:$/{print "  Package pin: 1.18.0-6ubuntu14"}' "$hostfx/apt-policy-packages.txt" >"$lab/aptp-pin.txt"
  PK_APTP="$lab/aptp-pin.txt" hrun "unknown line" 0 --config "$c" --stack host &&
    has "an unexpected line makes the package's origin unknown" 'deb-ubuntu-22.04/nginx 1.18.0-6ubuntu14  (origin unknown; not covered)'
  # A source name with "+" survives the purl's query encoding.
  { cat "$hostfx/dpkg-query.txt"; printf 'ii 	memtest86+	6.10-4	amd64	memtest86+	6.10-4
'; } >"$lab/dpkg-plus.txt"
  { cat "$hostfx/apt-policy-packages.txt"; printf 'memtest86+:
  Installed: 6.10-4
  Candidate: 6.10-4
  Version table:
 *** 6.10-4 500
        500 http://archive.ubuntu.com/ubuntu jammy/main amd64 Packages
        100 /var/lib/dpkg/status
'; } >"$lab/aptp-plus.txt"
  PK_DPKG="$lab/dpkg-plus.txt" PK_APTP="$lab/aptp-plus.txt" hrun "plus in a source name" 0 --config "$c" --stack host --full &&
    has "a + in a source name is kept" '{"ecosystem":"deb-ubuntu-22.04","name":"memtest86+","version":"6.10-4"}'
  # The same nginx after nginx.org's repository was removed: only dpkg
  # remembers 1.26.2, which is newer than anything Ubuntu offers, so its
  # origin is not inferred.
  awk '/^nginx:$/{print; getline; print; getline; print; getline; print; print " *** 1.26.2-1~jammy 100\n        100 /var/lib/dpkg/status\n     1.18.0-6ubuntu14.4 500\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages"; skip=1; next} /^[^ ].*:$/{skip=0} !skip' "$lab/aptp-ngx.txt" >"$lab/aptp-ngx2.txt"
  PK_DPKG="$lab/dpkg-ngx.txt" PK_APTP="$lab/aptp-ngx2.txt" hrun "nginx.org nginx, repository removed" 0 --config "$c" --stack host --full && {
    has "removed repository: origin unknown, not inferred" 'deb-ubuntu-22.04/nginx 1.26.2-1~jammy  (origin unknown; not covered)'
    lacks "removed repository: never sent" '"name":"nginx","version":"1.26.2-1~jammy"'
  }
  # apt's lists deleted (common in images): no origin can be told.
  printf 'Package files:\n 100 /var/lib/dpkg/status\n     release a=now\nPinned packages:\n' >"$lab/aptg-none.txt"
  awk '/^ {8}[0-9]+ http/{next} {print}' "$hostfx/apt-policy-packages.txt" >"$lab/aptp-none.txt"
  printf 'previous\n' >"$lab/out/host.cdx.json"
  PK_APTG="$lab/aptg-none.txt" PK_APTP="$lab/aptp-none.txt" hrun "no apt lists" 1 --config "$c" --stack host && {
    has "no apt lists: refuses, nothing would be checked" 'no installed package can be checked'
    has "no apt lists: names why" '(origin unknown; not covered)'
  }
  [ "$(cat "$lab/out/host.cdx.json")" = previous ] && ok "no apt lists: previous inventory kept" || bad "no apt lists: previous inventory replaced"
  PK_APTG="$lab/aptg-none.txt" PK_APTP="$lab/aptp-none.txt" hrun "no apt lists scheduled" 1 --config "$c" --stack host --scheduled && {
    lacks "no apt lists scheduled: names no package" 'openssl'
    has "no apt lists scheduled: says why without names" 'run this script without --scheduled to see why'
  }
  printf 'ii \tbash\t5.1-6ubuntu1\tamd64\t\t\n' >"$lab/dpkg-old.txt"
  PK_DPKG="$lab/dpkg-old.txt" hrun "dpkg without source fields" 1 --config "$c" --stack host && has "refuses a dpkg-query line without the source fields" 'dpkg-query printed an unexpected line'
  printf 'ii \tbash\t5.1"x\tamd64\tbash\t5.1"x\n' >"$lab/dpkg-quote.txt"
  PK_DPKG="$lab/dpkg-quote.txt" hrun "dpkg odd version" 1 --config "$c" --stack host && ok "refuses a version with a quote"
  # Alpine is read and sent by origin
  # package from Alpine's own repositories; held what it cannot place.
  ca=$(config alpine "$lab/out/alpine.cdx.json" "" '["zq-local-*"]')
  PK_OSREL="$alpfx/os-release" hrun "alpine" 0 --config "$ca" --stack host --full && {
    has "alpine: openssl's subpackages are sent as openssl" '{"ecosystem":"apk-alpine-3.22","name":"openssl","version":'
    lacks "alpine: never sends a subpackage name" '"name":"libcrypto3"'
    has "alpine: a version only the database lists is inferred as Alpine's" 'superseded versions inferred'
    has "alpine: a third-party repository is listed, not sent" 'apk-alpine-3.22/zq-agent 2.4.1-r0  (installed from another publisher; not covered)'
    has "alpine: a tagged edge repository is another publisher" 'apk-alpine-3.22/htop 3.4.1-r0  (installed from another publisher; not covered)'
    has "alpine: a private-pattern package is listed, never sent" 'apk-alpine-3.22/zq-local-tool 0.9.0-r0  (matches a private pattern; not covered)'
    lacks "alpine: no held name in the request" '"name":"zq-agent"'
    has "alpine: states each origin's count" 'from another repository, 1 of unknown origin'
    has "alpine: says what it cannot see" 'This scan cannot see: software not installed by the package manager'
    grep -q '"purl":"pkg:apk/alpine/libcrypto3@[^"]*?arch=x86_64&distro=alpine-3.22.2&upstream=openssl"' "$lab/out/alpine.cdx.json" &&
      ok "alpine: the inventory names the origin in upstream" || bad "alpine: purl form" "$(head -c 600 "$lab/out/alpine.cdx.json")"
  }
  # No repository line for a package: its origin is unknown, never guessed.
  awk '/^htop policy:$/{skip=1;next} /^[^ ].* policy:$/{skip=0} !skip' "$alpfx/apk-policy.txt" >"$lab/apkp-nohtop.txt"
  PK_OSREL="$alpfx/os-release" PK_APKP="$lab/apkp-nohtop.txt" hrun "alpine without a policy entry" 0 --config "$ca" --stack host --full &&
    has "alpine: a package apk policy does not list is origin unknown" 'apk-alpine-3.22/htop 3.4.1-r0  (origin unknown; not covered)'
  printf 'ID=alpine\nVERSION_ID=edge\n' >"$lab/os-edge"
  PK_OSREL="$lab/os-edge" hrun "alpine edge" 1 --config "$ca" --stack host && has "alpine edge: refused, advisories are per release" "names no Alpine release ('edge')"
  printf 'P:zq\nV:1.0-r0 "x"\nA:x86_64\no:zq\n\n' >"$lab/apkdb-odd"
  PK_OSREL="$alpfx/os-release" PK_APKDB="$lab/apkdb-odd" hrun "alpine odd database" 1 --config "$ca" --stack host && has "alpine: an unexpected database entry is not trusted" 'the apk database holds an unexpected entry'
  PK_OSREL="$alpfx/os-release" hrun "alpine scheduled" 0 --config "$ca" --stack host --scheduled && lacks "alpine scheduled: no package names" 'openssl'
  # RPM systems: the distribution's vendor is sent; any other is listed.
  cr=$(config rocky "$lab/out/rocky.cdx.json" "")
  PK_OSREL="$rpmfx/os-release" hrun "rocky" 0 --config "$cr" --stack host --full && {
    has "rocky: sends the binary package with its epoch" '{"ecosystem":"rpm-rocky-9","name":"openssl-libs","version":"1:3.0.7-27.el9"}'
    has "rocky: another vendor is listed, not sent" 'rpm-rocky-9/docker-ce 3:27.3.1-1.el9  (installed from another publisher; not covered)'
    has "rocky: no vendor is origin unknown" 'rpm-rocky-9/zq-local 0.9.0-1  (origin unknown; not covered)'
    lacks "rocky: never sends another vendor's name" '"name":"zq-agent"'
    lacks "rocky: skips gpg-pubkey" 'gpg-pubkey'
    has "rocky: the review lists 6 rows to send" 'CycloneDX input: 6 rows to send, 3 omitted.'
    has "rocky: directs the owner to release coverage" 'Only distribution packages are eligible for matching.'
    lacks "rocky: supported release is not awaiting a feed" 'Sent so PatchKeep can check them once it has advisory data'
    lacks "rocky: no false blanket denial of RPM coverage" 'no advisory data for rocky packages'
    has "rocky: states each vendor count" 'vendor: 6 the distribution'"'"'s, 2 another publisher'"'"'s, 1 none stated'
  }
  grep -q 'secret-value' "$hs/rpm.env" && bad "rpm saw an environment secret" || ok "rpm sees no environment secret"
  printf 'ID=linuxmint\nID_LIKE="ubuntu debian"\nVERSION_ID="21.3"\n' >"$lab/os-mint"
  mv "$hs/rpm" "$hs/rpm.off"
  PK_OSREL="$lab/os-mint" hrun "mint" 1 --config "$c" --stack host && has "a derivative is refused, not read as Ubuntu" "the distribution 'linuxmint' is not one the host scan reads"
  printf 'ID=debian\nVERSION_ID=\nPRETTY_NAME="Debian GNU/Linux trixie/sid"\n' >"$lab/os-sid"
  PK_OSREL="$lab/os-sid" hrun "debian sid" 1 --config "$c" --stack host && has "Debian testing: refused, advisories are per release" 'no numeric VERSION_ID'
  mv "$hs/rpm.off" "$hs/rpm"
  # (2) A Debian host is read the same way; its release's advisories are
  # not loaded, which the service says per row.
  sed 's/^ID=ubuntu$/ID=debian/; s/^VERSION_ID=.*/VERSION_ID="12"/' "$hostfx/os-release" >"$lab/os-debian"
  sed 's/o=Ubuntu/o=Debian/' "$hostfx/apt-policy.txt" >"$lab/aptg-debian.txt"
  PK_OSREL="$lab/os-debian" PK_APTG="$lab/aptg-debian.txt" hrun "debian" 0 --config "$c" --stack host --full &&
    has "Debian: sent under its own release key" '{"ecosystem":"deb-debian-12","name":"openssl","version":"3.0.2-0ubuntu1.29"}'
  PK_UNAME=FreeBSD hrun "freebsd" 1 --config "$c" --stack host && has "another system: refused" 'this system is FreeBSD'
  # macOS: the official taps' formulae and casks are sent
  # and wait; another tap's, or one with no receipt, is held for a choice.
  c=$(config mac "$lab/out/mac.cdx.json" "")
  PK_UNAME=Darwin hrun "macOS" 0 --config "$c" --stack host --full && {
    has "macOS: notes curated NVD and CISA KEV matching" 'Official Homebrew tap formulae and casks (homebrew/core, homebrew/cask) are matched against curated NVD and CISA KEV advisories'
    has "macOS: lists each formula version" 'formula python@3.12 3.12.7'
    has "macOS: lists casks" 'cask    firefox 133.0'
    has "macOS: sends a core formula" '{"ecosystem":"brew","name":"openssl@3","version":"3.4.0"}'
    has "macOS: sends both installed versions" '{"ecosystem":"brew","name":"python@3.12","version":"3.12.7"}'
    has "macOS: sends an official cask" '{"ecosystem":"brew-cask","name":"firefox","version":"133.0"}'
    has "macOS: a comma version is sent unknown" '{"ecosystem":"brew-cask","name":"zqviewer","version":""}'
    lacks "macOS: another tap's formula is not sent" '"name":"zqtool"'
    lacks "macOS: a formula with no receipt is not sent" '"name":"zqnoreceipt"'
    has "macOS: another tap is held for a choice" 'brew/zqtool  (from another tap)'
    has "macOS: a missing receipt is held for a choice" 'brew/zqnoreceipt  (tap not stated)'
    has "macOS: the listing marks the held tap" 'formula zqtool 2.0.1  (tap zqcorp/tools: held)'
    lacks "macOS: covered Homebrew packages no longer wait" 'Sent so PatchKeep can check them once it has advisory data'
    has "macOS: the recipe line names the system" 'macOS 15.7.2: 6 Homebrew formula versions and 2 casks, read with their install receipts (2 from another tap or with no receipt)'
  }
  PK_UNAME=Darwin hrun "macOS --send with a held tap" 1 --config "$c" --stack host --send && has "macOS: --send waits for a choice on another tap" '2 identities await a choice'
  PK_UNAME=Darwin hrun "macOS scheduled" 0 --config "$c" --stack host --scheduled && lacks "macOS scheduled: no package names" 'openssl'
  grep -q 'secret-value' "$hs/brew.env" && bad "brew saw an environment secret" || ok "brew sees no environment secret"
  grep -q 'HOMEBREW_NO_AUTO_UPDATE=1' "$hs/brew.env" && ok "brew runs with auto-update off" || bad "brew auto-update not off"
else
  skipped "host recipe" "python3 not installed (the dpkg order shim)"
fi

# --- the display -----------------------
# A pseudo-terminal from python3's pty module stands in for the owner's
# terminal: the same run decorated (colour, spinner) and plain must say the
# same words; nothing decorates without a terminal, under NO_COLOR, with
# TERM=dumb, --scheduled or --plain; Ctrl-C during the spinner restores the
# cursor and leaves the previous inventory.
if have python3 && have go; then
  cat >"$lab/ptyrun.py" <<'PY'
import os, pty, signal, subprocess, sys, time
# ptyrun.py OUT INTERRUPT_AFTER -- ENV=VALUE... -- COMMAND...: run COMMAND
# with only ENV, its output on a 80x50 pseudo-terminal, saved raw to OUT;
# with INTERRUPT_AFTER > 0, Ctrl-C (SIGINT to its process group) then.
out, after = sys.argv[1], float(sys.argv[2])
rest = sys.argv[4:]
i = rest.index("--")
env = dict(e.split("=", 1) for e in rest[:i])
for key in ("GOMODCACHE", "GOCACHE", "GOWORK", "GOTOOLCHAIN", "GOPROXY"):
    if key in os.environ:
        env[key] = os.environ[key]
cmd = rest[i + 1:]
m, s = pty.openpty()
import fcntl, struct, termios
fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 80, 0, 0))
# Background test runners can leave SIGINT ignored across exec. Give the
# simulated terminal the interactive signal disposition before launching.
old_int = signal.signal(signal.SIGINT, signal.SIG_DFL)
p = subprocess.Popen(cmd, stdin=s, stdout=s, stderr=s, env=env, start_new_session=True)
signal.signal(signal.SIGINT, old_int)
os.close(s)
data, t0, sent = b"", time.time(), False
while True:
    if after > 0 and not sent and time.time() - t0 > after:
        os.killpg(p.pid, signal.SIGINT); sent = True
    try:
        import select
        r, _, _ = select.select([m], [], [], 0.05)
        if r:
            chunk = os.read(m, 65536)
            if not chunk: break
            data += chunk
        elif p.poll() is not None:
            break
    except OSError:
        break
p.wait()
open(out, "wb").write(data)
sys.exit(p.returncode if p.returncode >= 0 else 128 - p.returncode)
PY
  # The words a terminal shows: each line after its last carriage return,
  # escape sequences dropped, marks as their plain words, spaces squeezed.
  words() { python3 -I -c 'import re,sys
t=open(sys.argv[1],"rb").read().decode("utf-8","replace").replace("\r\n","\n")
o=[]
for l in t.split("\n"):
    l=l.split("\r")[-1]
    l=re.sub(r"\x1b\[[0-9;?]*[A-Za-z]","",l)
    l=l.replace("\u2713","ok").replace("\u2717","x")
    l=" ".join(l.split())
    if l: o.append(l)
print("\n".join(o))' "$1"; }
  d=$(copy go-app display); c=$(config display "$lab/out/display.json" "")
  ptyrun() { # NAME OUT INTERRUPT ENV... -- ARGS...
    pn=$1 po=$2 pi=$3; shift 3
    set +e; python3 -I "$lab/ptyrun.py" "$po" "$pi" -- "$@"; prc=$?; set -e
  }
  ptyrun deco "$lab/deco.out" 0 "PATH=$PATH" "HOME=$HOME" LANG=en_US.UTF-8 COLUMNS=80 TERM=xterm-256color -- /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$d"
  grep -q "$(printf '\033')\[" "$lab/deco.out" && ok "display: a terminal is decorated (colour codes present)" || bad "display: no colour on a terminal" "$(cat -v "$lab/deco.out" | head -20)"
  grep -q '✓' "$lab/deco.out" && ok "display: a UTF-8 terminal shows ✓" || bad "display: no ✓" "$(cat -v "$lab/deco.out" | head -5)"
  set +e; (cd "$lab" && COLUMNS=80 /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$d" >"$lab/plain.out" 2>&1); set -e
  if grep -q "$(printf '\033')" "$lab/plain.out" || grep -q "$(printf '\r')" "$lab/plain.out"; then bad "display: piped output has a control code"; else ok "display: piped output has no control code"; fi
  if [ "$(words "$lab/deco.out")" = "$(words "$lab/plain.out")" ]; then ok "display: decorated and plain runs say the same words"
  else bad "display: decorated and plain words differ" "$(words "$lab/deco.out" >"$lab/w1"; words "$lab/plain.out" >"$lab/w2"; diff "$lab/w1" "$lab/w2")"; fi
  for v in "NO_COLOR=1 TERM=xterm-256color" "TERM=dumb" "TERM=xterm-256color --plain" "TERM=xterm-256color --scheduled"; do
    envs=${v%% --*} flag=; case "$v" in *--*) flag="--${v#*--}" ;; esac
    rm -f "$lab/v.out"
    ptyrun "$v" "$lab/v.out" 0 "PATH=$PATH" "HOME=$HOME" LANG=en_US.UTF-8 COLUMNS=80 $envs -- /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$d" $flag
    if [ "$prc" -ne 0 ] || [ ! -s "$lab/v.out" ] || grep -q "$(printf '\033')" "$lab/v.out"; then bad "display: expected successful nonempty plain output with $v (exit $prc)" "$([ -f "$lab/v.out" ] && cat -v "$lab/v.out" | head)"; else ok "display: no control code on a terminal with $v"; fi
  done
  # The refusal path decorates too, and its words match the plain ones.
  printf 'module example.org/x\n\ngo 1.22\n' >"$lab/two.mod"
  mkdir -p "$lab/two" && cp "$lab/two.mod" "$lab/two/go.mod" && cp "$fixtures/npm-app/package.json" "$fixtures/npm-app/package-lock.json" "$lab/two/"
  ptyrun refusal "$lab/r1.out" 0 "PATH=$PATH" "HOME=$HOME" LANG=en_US.UTF-8 COLUMNS=80 TERM=xterm-256color -- /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$lab/two"
  set +e; (cd "$lab" && COLUMNS=80 /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$lab/two" >"$lab/r2.out" 2>&1); set -e
  [ "$(words "$lab/r1.out")" = "$(words "$lab/r2.out")" ] && grep -q '✗' "$lab/r1.out" && ok "display: a refusal says the same words decorated (✗) and plain (x)" ||
    bad "display: refusal words differ" "$(words "$lab/r1.out"; echo ---; words "$lab/r2.out")"
  # Ctrl-C while the spinner turns over a slow go: the cursor comes back
  # and the previous inventory stays.
  mkdir -p "$lab/slow"
  printf '#!/bin/sh\ncase "$1" in list) sleep 5 ;; esac\nexec %s "$@"\n' "$(command -v go)" >"$lab/slow/go"; chmod +x "$lab/slow/go"
  printf 'previous\n' >"$lab/out/display.json"
  ptyrun ctrlc "$lab/c.out" 1.5 "PATH=$lab/slow:$PATH" HOME="$HOME" LANG=en_US.UTF-8 COLUMNS=80 TERM=xterm-256color -- /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$d"
  esc=$(printf '\033')
  last_hide=$(grep -o "$esc\[?25[lh]" "$lab/c.out" | tail -1)
  [ "$prc" = 130 ] && [ "$last_hide" = "$esc[?25h" ] && grep -q 'go list' "$lab/c.out" && ok "display: Ctrl-C during the spinner restores the cursor (exit $prc)" ||
    bad "display: Ctrl-C: exit $prc, last cursor code $(printf '%s' "$last_hide" | cat -v)" "$(cat -v "$lab/c.out" | tail -5)"
  [ "$(cat "$lab/out/display.json")" = previous ] && ok "display: Ctrl-C leaves the previous inventory" || bad "display: Ctrl-C replaced the inventory"
  grep -q 'Stopped. Nothing was sent' "$lab/c.out" && ok "display: Ctrl-C says nothing was sent" || bad "display: Ctrl-C message" "$(cat -v "$lab/c.out" | tail -3)"
  # Widths: no line of the plain story is wider than the terminal, except
  # a Next command, which is never cut.
  for w in 60 80 120; do
    set +e; out=$(cd "$lab" && COLUMNS=$w /bin/sh "$helper" --collector "$lab/patchkeep" --config "$c" --repo "$d" 2>&1); set -e
    wide=$(printf '%s\n' "$out" | grep -v '^          ' | python3 -I -c 'import sys
w=int(sys.argv[1])
for l in sys.stdin.buffer.read().decode("utf-8").split("\n"):
    if len(l) > w: print(l)' "$w" | head -3)
    [ -z "$wide" ] && ok "display: fits $w columns (Next commands aside)" || bad "display: lines wider than $w" "$wide"
  done
  run "--explain" 0 --explain && has "--explain says what it never does" "Never: install, build or run anything from the repository"
else
  skipped "display" "python3 or go not installed"
fi

# missing npm and python3 prints valid POSIX shell check ('command -v npm || command -v python3').
d=$(copy npm-app no-reader); c=$(config no-reader "$lab/out/no-reader.json" "")
mkdir -p "$lab/empty-bin"
for _t in awk basename cat chmod cp cut date dirname env fold grep head mkdir mktemp mv pwd rm sed sort tail tr uname wc; do
  _p=$(command -v "$_t" 2>/dev/null || true)
  [ -n "$_p" ] && ln -sf "$_p" "$lab/empty-bin/$_t"
done
set +e
out=$(PATH="$lab/empty-bin" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$d" --stack npm 2>&1)
rc=$?
set -e
[ "$rc" = 1 ] && ok "missing npm+python3 refused" || bad "expected exit 1, got $rc" "$out"
has "prints valid command -v || check" "command -v npm || command -v python3"
lacks "never prints invalid command -v npm or command -v python3" "command -v npm or command -v python3"
lacks "never prints invalid command -v npm (10.2+)" "command -v npm (10.2+)"
set +e
chk_out=$(PATH="$lab/empty-bin" /bin/sh -c 'command -v npm || command -v python3' 2>&1)
chk_rc=$?
set -e
[ "$chk_rc" != 0 ] && [ -z "$chk_out" ] && ok "pasted check exits non-zero with empty output when both readers absent" || bad "check rc=$chk_rc out=$chk_out" "$chk_out"

# Windows CRLF go.work + go.mod must strip CR so main_modules,
# go_mod, and offline require blocks parse cleanly and hold same-org private
# modules local when GOPRIVATE is unset.
crlf_work="$lab/go-work-crlf"
mkdir -p "$crlf_work"
printf 'go 1.22\r\n\r\nuse .\r\n' >"$crlf_work/go.work"
printf 'module github.com/example-workspace-org/app\r\n\r\ngo 1.22.0\r\n\r\nrequire (\r\n\tgithub.com/gorilla/websocket v1.5.0\r\n\tgithub.com/example-workspace-org/auth-core v0.4.2\r\n\tcorp.internal/billing v0.1.0\r\n)\r\n' >"$crlf_work/go.mod"
c=$(config go-work-crlf "$lab/out/go-work-crlf.json" "")
set +e
out=$(PATH="$lab/empty-bin" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$crlf_work" --stack go-modules 2>&1)
rc=$?
set -e
[ "$rc" = 0 ] && ok "CRLF go.work + go.mod offline review exits 0" || bad "CRLF go.work exit $rc" "$out"
has "CRLF go.work holds same-org auth-core local" "github.com/example-workspace-org/auth-core"
has "CRLF go.work holds both private modules" "2 held on this machine until you choose"
has "CRLF go.work keeps websocket ready to send" "github.com/gorilla/websocket"
if grep -q '"main_modules":\["github.com/example-workspace-org/app"\]' "$lab/out/go-work-crlf.json"; then
  ok "CRLF go.work emits clean main_modules without CR"
else
  bad "main_modules missing or malformed" "$(cat "$lab/out/go-work-crlf.json")"
fi

# CRLF go.work pointing to ./app submodule
# (without "." in go.work) extracts main_modules and dependencies cleanly.
crlf_sub="$lab/go-work-sub"
mkdir -p "$crlf_sub/app"
printf 'go 1.22\r\n\r\nuse (\r\n\t./app\r\n)\r\n' >"$crlf_sub/go.work"
printf 'module github.com/example-workspace-org/subapp\r\n\r\ngo 1.22.0\r\n\r\nrequire github.com/gorilla/websocket v1.5.0\r\nrequire github.com/example-workspace-org/auth-core v0.4.2\r\n' >"$crlf_sub/app/go.mod"
c=$(config go-work-sub "$lab/out/go-work-sub.json" "")
set +e
out=$(PATH="$lab/empty-bin" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$crlf_sub" --stack go-modules 2>&1)
rc=$?
set -e
[ "$rc" = 0 ] && ok "CRLF go.work ./app submodule offline review exits 0" || bad "CRLF submodule exit $rc" "$out"
has "CRLF submodule holds same-org auth-core local" "1 held on this machine until you choose"
has "CRLF submodule names auth-core as held" "golang/github.com/example-workspace-org/auth-core"

if command -v go >/dev/null 2>&1; then
  live_sub="$lab/go-work-sub-live"
  mkdir -p "$live_sub/app"
  printf 'go 1.22.0\r\n\r\nuse ./app\r\n' >"$live_sub/go.work"
  printf 'module github.com/example-workspace-org/subapp\r\n\r\ngo 1.22.0\r\n' >"$live_sub/app/go.mod"
  printf 'package app\r\n\r\nfunc Hello() string { return "hi" }\r\n' >"$live_sub/app/app.go"
  c=$(config go-work-sub-live "$lab/out/go-work-sub-live.json" "")
  set +e
  out=$(/bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$live_sub" --stack go-modules 2>&1)
  rc=$?
  set -e
  [ "$rc" = 0 ] && ok "live go list on CRLF go.work ./app submodule exits 0" || bad "live submodule exit $rc" "$out"
fi

# Missing SBOM parent directory must not leak a shell `cd:` error
# or emit a corrupted `--sbom /bom.json` Next command.
missing_sbom="$lab/does-not-exist/target/bom.json"
c=$(config missing-sbom "$lab/out/missing-sbom.json" "")
set +e
out=$(/bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$lab" --stack sbom --sbom "$missing_sbom" 2>&1)
rc=$?
set -e
[ "$rc" != 0 ] && ok "missing SBOM parent exits non-zero" || bad "expected non-zero exit" "$out"
has "reports SBOM file not found" "SBOM file not found: $missing_sbom"
if printf '%s' "$out" | grep -q "can't cd to\|cd:"; then
  bad "leaked raw shell cd error" "$out"
else
  ok "no raw shell cd error leaked"
fi
if printf '%s' "$out" | grep -q -- "--sbom /bom.json"; then
  bad "emitted broken --sbom /bom.json" "$out"
else
  ok "Next command preserves missing SBOM path"
fi
has "Next command includes full missing SBOM path" "--sbom $missing_sbom"

# --- npm ESBOMPROBLEMS platform-excluded optional fallback ---
if command -v python3 >/dev/null 2>&1; then
  esbom_bin="$lab/esbom-bin"
  mkdir -p "$esbom_bin"
  # Deterministic npm shim: simulates npm 10.9.0 returning ESBOMPROBLEMS with a
  # missing transitive child of @tailwindcss/oxide-wasm32-wasi@4.1.17.
  cat >"$esbom_bin/npm" <<'SHIM'
#!/bin/sh
if [ "$1" = "--offline" ] && [ "$2" = "--version" ]; then
  echo "10.9.0"
  exit 0
fi
if [ "$1" = "sbom" ]; then
  printf 'npm error code ESBOMPROBLEMS\n' >&2
  printf 'npm error missing: @emnapi/core@^1.6.0, required by @tailwindcss/oxide-wasm32-wasi@4.1.17\n' >&2
  printf 'npm error missing: @emnapi/runtime@^1.6.0, required by @tailwindcss/oxide-wasm32-wasi@4.1.17\n' >&2
  exit 1
fi
exit 1
SHIM
  chmod +x "$esbom_bin/npm"
  # Deterministic node shim: reports controllable platform/arch for Rosetta scenarios.
  cat >"$esbom_bin/node" <<'SHIM'
#!/bin/sh
if [ "$1" = "-e" ] && printf '%s' "$2" | grep -q 'process.platform'; then
  printf '%s %s' "${ESBOM_NODE_PLATFORM:-darwin}" "${ESBOM_NODE_ARCH:-arm64}"
  exit 0
fi
exit 1
SHIM
  chmod +x "$esbom_bin/node"

  esbom_path="$esbom_bin:$(dirname "$(command -v python3)"):/usr/bin:/bin"

  # package.json matches lockfile, optional:true parent has cpu:["wasm32"]
  # (excluded on darwin/arm64) -> falls back offline to npm_lockfile_extract.
  r5_repo="$lab/esbom-r5"
  mkdir -p "$r5_repo"
  cat >"$r5_repo/package.json" <<'JSON'
{
  "name": "esbom-r5-app",
  "version": "1.0.0",
  "dependencies": {
    "debug": "^4.3.4"
  },
  "optionalDependencies": {
    "@tailwindcss/oxide-wasm32-wasi": "4.1.17"
  }
}
JSON
  cat >"$r5_repo/package-lock.json" <<'JSON'
{
  "name": "esbom-r5-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "esbom-r5-app",
      "version": "1.0.0",
      "dependencies": {
        "debug": "^4.3.4"
      },
      "optionalDependencies": {
        "@tailwindcss/oxide-wasm32-wasi": "4.1.17"
      }
    },
    "node_modules/debug": {
      "version": "4.4.3",
      "resolved": "https://registry.npmjs.org/debug/-/debug-4.4.3.tgz"
    },
    "node_modules/@tailwindcss/oxide-wasm32-wasi": {
      "version": "4.1.17",
      "resolved": "https://registry.npmjs.org/@tailwindcss/oxide-wasm32-wasi/-/oxide-wasm32-wasi-4.1.17.tgz",
      "optional": true,
      "cpu": ["wasm32"]
    }
  }
}
JSON
  c=$(config esbom-r5 "$lab/out/esbom-r5.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" ESBOM_NODE_PLATFORM=darwin ESBOM_NODE_ARCH=arm64 /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r5_repo" --stack npm --full 2>&1)
  rc=$?
  set -e
  [ "$rc" = 0 ] && ok "platform-excluded optional ESBOMPROBLEMS falls back offline" || bad "expected exit 0, got $rc" "$out"
  has "mode notes optional-dependency ESBOMPROBLEMS fallback" "platform-excluded optional-dependency ESBOMPROBLEMS"
  has "extracted debug package" '"name":"debug","version":"4.4.3"'

  # optional parent moved from optionalDependencies to dependencies in package.json
  # while keeping stale optional:true in lockfile -> MUST REFUSE.
  r6c_repo="$lab/esbom-r6c"
  cp -R "$r5_repo" "$r6c_repo"
  cat >"$r6c_repo/package.json" <<'JSON'
{
  "name": "esbom-r5-app",
  "version": "1.0.0",
  "dependencies": {
    "debug": "^4.3.4",
    "@tailwindcss/oxide-wasm32-wasi": "4.1.17"
  }
}
JSON
  printf 'previous-r6c\n' >"$lab/out/esbom-r6c.cdx.json"
  c=$(config esbom-r6c "$lab/out/esbom-r6c.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" ESBOM_NODE_PLATFORM=darwin ESBOM_NODE_ARCH=arm64 /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6c_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "optional moved to required in package.json refuses" || bad "expected exit 1, got $rc" "$out"
  has "names ESBOMPROBLEMS" "npm ESBOMPROBLEMS"
  [ "$(cat "$lab/out/esbom-r6c.cdx.json")" = "previous-r6c" ] && ok "previous inventory preserved" || bad "previous inventory clobbered"

  # current-platform optional parent (no mismatching os/cpu) with missing child -> MUST REFUSE.
  r6d_repo="$lab/esbom-r6d"
  cp -R "$r5_repo" "$r6d_repo"
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
del d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["cpu"]
json.dump(d,open(f,"w"),indent=2)' "$r6d_repo"
  printf 'previous-r6d\n' >"$lab/out/esbom-r6d.cdx.json"
  c=$(config esbom-r6d "$lab/out/esbom-r6d.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" ESBOM_NODE_PLATFORM=darwin ESBOM_NODE_ARCH=arm64 /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6d_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "current-platform optional parent without os/cpu exclusion refuses" || bad "expected exit 1, got $rc" "$out"
  [ "$(cat "$lab/out/esbom-r6d.cdx.json")" = "previous-r6d" ] && ok "previous inventory preserved" || bad "previous inventory clobbered"

  # devOptional:true parent with missing child -> MUST REFUSE even with cpu mismatch.
  r6e_repo="$lab/esbom-r6e"
  cp -R "$r5_repo" "$r6e_repo"
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["devOptional"]=True
json.dump(d,open(f,"w"),indent=2)' "$r6e_repo"
  c=$(config esbom-r6e "$lab/out/esbom-r6e.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" ESBOM_NODE_PLATFORM=darwin ESBOM_NODE_ARCH=arm64 /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6e_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "devOptional parent refuses" || bad "expected exit 1, got $rc" "$out"

  # Rosetta-style mismatch where Node reports x64 matching parent cpu:["x64"] -> MUST REFUSE.
  # Use a separate node shim directory because safe() strips custom env vars.
  esbom_bin_x64="$lab/esbom-bin-x64"
  mkdir -p "$esbom_bin_x64"
  cp "$esbom_bin/npm" "$esbom_bin_x64/npm"
  cat >"$esbom_bin_x64/node" <<'SHIM'
#!/bin/sh
if [ "$1" = "-e" ] && printf '%s' "$2" | grep -q 'process.platform'; then
  printf 'darwin x64'
  exit 0
fi
exit 1
SHIM
  chmod +x "$esbom_bin_x64/node"
  esbom_path_x64="$esbom_bin_x64:$(dirname "$(command -v python3)"):/usr/bin:/bin"
  r6f_repo="$lab/esbom-r6f"
  cp -R "$r5_repo" "$r6f_repo"
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["cpu"]=["x64"]
json.dump(d,open(f,"w"),indent=2)' "$r6f_repo"
  c=$(config esbom-r6f "$lab/out/esbom-r6f.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path_x64" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6f_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "Rosetta Node x64 arch matching cpu:[x64] refuses" || bad "expected exit 1, got $rc" "$out"

  # missing dependency required by root package itself -> MUST REFUSE.
  esbom_bin_root="$lab/esbom-bin-root"
  mkdir -p "$esbom_bin_root"
  cp "$esbom_bin/node" "$esbom_bin_root/node"
  cat >"$esbom_bin_root/npm" <<'SHIM'
#!/bin/sh
if [ "$1" = "--offline" ] && [ "$2" = "--version" ]; then echo "10.9.0"; exit 0; fi
if [ "$1" = "sbom" ]; then
  printf 'npm error code ESBOMPROBLEMS\n' >&2
  printf 'npm error missing: left-pad@^1.3.0, required by esbom-r5-app@1.0.0\n' >&2
  exit 1
fi
exit 1
SHIM
  chmod +x "$esbom_bin_root/npm"
  esbom_path_root="$esbom_bin_root:$(dirname "$(command -v python3)"):/usr/bin:/bin"
  c=$(config esbom-r6a "$lab/out/esbom-r6a.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path_root" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r5_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "missing dep required by root package refuses" || bad "expected exit 1, got $rc" "$out"

  # mixed invalid: + platform-excluded missing: -> MUST REFUSE.
  esbom_bin_inv="$lab/esbom-bin-inv"
  mkdir -p "$esbom_bin_inv"
  cp "$esbom_bin/node" "$esbom_bin_inv/node"
  cat >"$esbom_bin_inv/npm" <<'SHIM'
#!/bin/sh
if [ "$1" = "--offline" ] && [ "$2" = "--version" ]; then echo "10.9.0"; exit 0; fi
if [ "$1" = "sbom" ]; then
  printf 'npm error code ESBOMPROBLEMS\n' >&2
  printf 'npm error invalid: ms@1.0.0 /repo/node_modules/ms\n' >&2
  printf 'npm error missing: @emnapi/core@^1.6.0, required by @tailwindcss/oxide-wasm32-wasi@4.1.17\n' >&2
  exit 1
fi
exit 1
SHIM
  chmod +x "$esbom_bin_inv/npm"
  esbom_path_inv="$esbom_bin_inv:$(dirname "$(command -v python3)"):/usr/bin:/bin"
  c=$(config esbom-r6b "$lab/out/esbom-r6b.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path_inv" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r5_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "mixed invalid: + optional missing: refuses" || bad "expected exit 1, got $rc" "$out"

  # unexpected npm error (e.g. extraneous:) alongside optional missing: -> MUST REFUSE (strict allowlist).
  esbom_bin_ext="$lab/esbom-bin-ext"
  mkdir -p "$esbom_bin_ext"
  cp "$esbom_bin/node" "$esbom_bin_ext/node"
  cat >"$esbom_bin_ext/npm" <<'SHIM'
#!/bin/sh
if [ "$1" = "--offline" ] && [ "$2" = "--version" ]; then echo "10.9.0"; exit 0; fi
if [ "$1" = "sbom" ]; then
  printf 'npm error code ESBOMPROBLEMS\n' >&2
  printf 'npm error extraneous: evil-pkg@1.0.0 /repo/node_modules/evil-pkg\n' >&2
  printf 'npm error missing: @emnapi/core@^1.6.0, required by @tailwindcss/oxide-wasm32-wasi@4.1.17\n' >&2
  exit 1
fi
exit 1
SHIM
  chmod +x "$esbom_bin_ext/npm"
  esbom_path_ext="$esbom_bin_ext:$(dirname "$(command -v python3)"):/usr/bin:/bin"
  c=$(config esbom-r6g "$lab/out/esbom-r6g.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path_ext" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r5_repo" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "extraneous: error alongside optional missing: refuses" || bad "expected exit 1, got $rc" "$out"

  # cpu:["any"] and os:["any"] match all platforms -> MUST REFUSE and keep previous inventory.
  r6h_cpu="$lab/esbom-r6h-cpu"
  cp -R "$r5_repo" "$r6h_cpu"
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["cpu"]=["any"]
json.dump(d,open(f,"w"),indent=2)' "$r6h_cpu"
  printf 'previous-r6h-cpu\n' >"$lab/out/esbom-r6h-cpu.cdx.json"
  c=$(config esbom-r6h-cpu "$lab/out/esbom-r6h-cpu.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6h_cpu" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "cpu:[any] wildcard matches host and refuses" || bad "expected exit 1 for cpu:[any], got $rc" "$out"
  [ "$(cat "$lab/out/esbom-r6h-cpu.cdx.json")" = "previous-r6h-cpu" ] && ok "cpu:[any] preserves previous inventory" || bad "cpu:[any] clobbered previous inventory"

  r6h_os="$lab/esbom-r6h-os"
  cp -R "$r5_repo" "$r6h_os"
  python3 -c 'import json,sys
f=sys.argv[1]+"/package-lock.json"; d=json.load(open(f))
del d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["cpu"]
d["packages"]["node_modules/@tailwindcss/oxide-wasm32-wasi"]["os"]=["any"]
json.dump(d,open(f,"w"),indent=2)' "$r6h_os"
  printf 'previous-r6h-os\n' >"$lab/out/esbom-r6h-os.cdx.json"
  c=$(config esbom-r6h-os "$lab/out/esbom-r6h-os.cdx.json" "")
  set +e
  out=$(PATH="$esbom_path" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$r6h_os" --stack npm 2>&1)
  rc=$?
  set -e
  [ "$rc" = 1 ] && ok "os:[any] wildcard matches host and refuses" || bad "expected exit 1 for os:[any], got $rc" "$out"
  [ "$(cat "$lab/out/esbom-r6h-os.cdx.json")" = "previous-r6h-os" ] && ok "os:[any] preserves previous inventory" || bad "os:[any] clobbered previous inventory"
fi

# --- Offline go list env isolation ---
go_iso_bin="$lab/go-iso-bin"
go_iso_repo="$lab/go-iso-repo"
go_iso_env="$lab/go-iso-captured.env"
mkdir -p "$go_iso_bin" "$go_iso_repo"
printf 'module example.com/isoapp\n\ngo 1.22.0\n\nrequire golang.org/x/net v0.25.0\n' >"$go_iso_repo/go.mod"
cat >"$go_iso_bin/go" <<SHIM
#!/bin/sh
if [ "\$1" = "env" ]; then
  exit 0
fi
if [ "\$1" = "list" ]; then
  printf 'GOENV=%s\nGONOPROXY=%s\nGOPROXY=%s\nGOSUMDB=%s\nGOTOOLCHAIN=%s\n' "\$GOENV" "\$GONOPROXY" "\$GOPROXY" "\$GOSUMDB" "\$GOTOOLCHAIN" >"$go_iso_env"
  printf '"golang.org/x/net" "v0.25.0"\n'
  exit 0
fi
exit 1
SHIM
chmod +x "$go_iso_bin/go"
c=$(config go-iso "$lab/out/go-iso.json" "" '["github.com/acme/*"]')
set +e
out=$(PATH="$go_iso_bin:/usr/bin:/bin" GOPRIVATE="github.com/acme/*" GONOPROXY="github.com/acme/*" /bin/sh "$helper" --plain --collector "$lab/patchkeep" --config "$c" --repo "$go_iso_repo" --stack go-modules 2>&1)
rc=$?
set -e
[ "$rc" = 0 ] && ok "go list isolation: offline go list succeeded" || bad "go list isolation: exit $rc" "$out"
_captured=$(cat "$go_iso_env" 2>/dev/null || true)
for _kv in "GOENV=off" "GONOPROXY=none" "GOPROXY=off" "GOSUMDB=off" "GOTOOLCHAIN=local"; do
  case "$_captured" in
    *"$_kv"*) ok "go list isolation: $_kv set" ;;
    *) bad "go list isolation: missing $_kv" "$_captured" ;;
  esac
done

# --- Unknown-option / positional-arg / --scheduled stderr never leaks private values ---
set +e
out=$(/bin/sh "$helper" --config "$c" --repo=/secret/private-marker 2>&1)
rc=$?
set -e
[ "$rc" = 2 ] && ok "--repo=/secret/... exits 2" || bad "expected exit 2, got $rc" "$out"
has "strips value from unknown --opt=val" "patkp-inventory.sh: unknown option: --repo"
lacks "never echoes attached value" "private-marker"

set +e
out=$(/bin/sh "$helper" --config "$c" /secret/private-marker 2>&1)
rc=$?
set -e
[ "$rc" = 2 ] && ok "unexpected positional arg exits 2" || bad "expected exit 2, got $rc" "$out"
has "reports generic unexpected argument" "patkp-inventory.sh: unexpected argument"
lacks "never echoes positional argument" "private-marker"

for _sched_case in "before" "after" "positional"; do
  set +e
  case "$_sched_case" in
    before)     out=$(/bin/sh "$helper" --scheduled --repo=/secret/private-marker 2>&1) ;;
    after)      out=$(/bin/sh "$helper" --repo=/secret/private-marker --scheduled 2>&1) ;;
    positional) out=$(/bin/sh "$helper" --config "$c" --scheduled /secret/private-marker 2>&1) ;;
  esac
  rc=$?
  set -e
  [ "$rc" = 2 ] && ok "--scheduled ($_sched_case) exits 2" || bad "--scheduled ($_sched_case) expected exit 2, got $rc" "$out"
  lacks "--scheduled ($_sched_case) never leaks private-marker" "private-marker"
done

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" = 0 ]
