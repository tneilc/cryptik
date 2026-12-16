#!/usr/bin/env bash
# Checks cryptik against Cryptomator's own vault library (cryptofs, the code
# inside the Cryptomator apps), in both directions and for both cipher modes:
#
#   1. Cryptomator creates a vault and writes a test tree -> cryptik reads it
#   2. cryptik renames, edits, truncates, deletes in it   -> Cryptomator reads it
#   3. Cryptomator edits cryptik's result                 -> cryptik reads it
#   4. cryptik creates a vault and writes the tree        -> Cryptomator reads it
#
# Every step compares a listing with SHA-256 of every file against a plain
# folder that got the same edits.
#
# Needs Java 25+ and Maven. By default it uses the copies in
# ~/.cache/cryptik-interop/{jdk,maven}; set JAVA and MVN to use others.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tools="${CRYPTIK_INTEROP_TOOLS:-$HOME/.cache/cryptik-interop}"
if [[ -z "${JAVA:-}" ]]; then
	for j in "$tools/jdk/Contents/Home/bin/java" "$tools/jdk/bin/java" "$(command -v java || true)"; do
		[[ -x "$j" ]] && { JAVA=$j; break; }
	done
fi
MVN=${MVN:-$( [[ -x "$tools/maven/bin/mvn" ]] && echo "$tools/maven/bin/mvn" || command -v mvn || true)}
[[ -n "${JAVA:-}" && -n "$MVN" ]] || { echo "run.sh: need Java 25+ and Maven (see the comment at the top)" >&2; exit 1; }
export JAVA_HOME=$(cd "$(dirname "$JAVA")/.." && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "Building..."
jdir="$root/interop/java"
(cd "$jdir" && "$MVN" -q -Dmaven.repo.local="$tools/m2" dependency:build-classpath -Dmdep.outputFile=target/cp.txt)
cp=$(cat "$jdir/target/cp.txt")
"$JAVA_HOME/bin/javac" -cp "$cp" -d "$jdir/target/classes" "$jdir/src/main/java/Interop.java"
(cd "$root" && go build -o "$work/gotool" ./interop/gotool)

java_tool() { "$JAVA" -cp "$jdir/target/classes:$cp" Interop "$@"; }
go_tool() { "$work/gotool" "$@"; }

compare() { # label, expected, actual
	if diff <(LC_ALL=C sort "$2") <(LC_ALL=C sort "$3") >"$work/diff"; then
		echo "  ok    $1 ($(wc -l <"$2" | tr -d ' ') entries)"
	else
		echo "  FAIL  $1"
		sed 's/^/        /' "$work/diff" | head -40
		exit 1
	fi
}

pw='correct horse battery staple'
go_tool gentree "$work/tree"
go_tool dumpdir "$work/tree" >"$work/tree.txt"

for combo in SIV_GCM SIV_CTRMAC; do
	echo "$combo"
	v="$work/$combo-cryptomator"
	m="$work/$combo-mirror"

	java_tool create "$v" "$pw" "$combo"
	java_tool import "$v" "$pw" "$work/tree"
	go_tool dump "$v" "$pw" >"$work/out"
	compare "cryptik reads a vault Cryptomator wrote" "$work/tree.txt" "$work/out"

	cp -RP "$work/tree" "$m"
	go_tool mutate "$v" "$pw" "$m"
	go_tool dumpdir "$m" >"$work/expect"
	java_tool dump "$v" "$pw" >"$work/out"
	compare "Cryptomator reads cryptik's renames, writes, truncates, deletes" "$work/expect" "$work/out"
	go_tool dump "$v" "$pw" >"$work/out"
	compare "cryptik reads its own edits back" "$work/expect" "$work/out"

	java_tool mutate "$v" "$pw" "$m"
	go_tool dumpdir "$m" >"$work/expect"
	go_tool dump "$v" "$pw" >"$work/out"
	compare "cryptik reads Cryptomator's edits on top" "$work/expect" "$work/out"

	v2="$work/$combo-cryptik"
	go_tool create "$v2" "$pw" "$combo"
	go_tool import "$v2" "$pw" "$work/tree"
	java_tool dump "$v2" "$pw" >"$work/out"
	compare "Cryptomator reads a vault cryptik created" "$work/tree.txt" "$work/out"

	pw2='a new password, ünïcödé'
	go_tool passwd "$v" "$pw" "$pw2"
	java_tool dump "$v" "$pw2" >"$work/out"
	compare "Cryptomator opens with the password cryptik set" "$work/expect" "$work/out"
	if java_tool dump "$v" "$pw" >/dev/null 2>&1; then
		echo "  FAIL  Cryptomator still accepts the old password"; exit 1
	fi
	echo "  ok    Cryptomator rejects the old password"
	go_tool passwd "$v" "$pw2" "$pw"

	# Sync conflicts: identical copies resolved by each side must match.
	go_tool conflicts "$v2" "$pw"
	cp -R "$v2" "$work/$combo-conflicts-java"
	cp -R "$v2" "$work/$combo-conflicts-go"
	# The first listing resolves. (Cryptomator's first listing shows a removed
	# duplicate folder's original twice, so compare the second.)
	java_tool dump "$work/$combo-conflicts-java" "$pw" >/dev/null
	go_tool dump "$work/$combo-conflicts-go" "$pw" >/dev/null
	java_tool dump "$work/$combo-conflicts-java" "$pw" >"$work/expect"
	go_tool dump "$work/$combo-conflicts-go" "$pw" >"$work/out"
	compare "cryptik resolves sync conflicts exactly like Cryptomator" "$work/expect" "$work/out"
	go_tool dump "$work/$combo-conflicts-java" "$pw" >"$work/out"
	compare "cryptik reads a vault after Cryptomator resolved conflicts" "$work/expect" "$work/out"
	java_tool dump "$work/$combo-conflicts-go" "$pw" >"$work/out"
	compare "Cryptomator reads a vault after cryptik resolved conflicts" "$work/expect" "$work/out"
	rm -rf "$work/$combo-conflicts-java" "$work/$combo-conflicts-go"

	for vv in "$v" "$v2"; do
		n=$(java_tool check-dirids "$vv" "$pw" "$combo")
		echo "  ok    Cryptomator verifies all $n dirid.c9r backups in $(basename "$vv")"
	done
done
echo "All interop checks passed."
