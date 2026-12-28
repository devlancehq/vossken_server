#!/usr/bin/env bash
# Checks a version tag before a release and prints prerelease=true or prerelease=false.
#
#   scripts/check-tag.sh v1.2.0            a release: the commit must be on origin/main
#   scripts/check-tag.sh v1.2.0-beta.1     a pre-release: the commit must be on origin/alpha
#
# Allowed endings: -alpha.N, -beta.N and -rc.N.
set -euo pipefail

tag=${1:?usage: $0 <tag>}
n='(0|[1-9][0-9]*)'
if [[ $tag =~ ^v$n\.$n\.$n$ ]]; then
	branch=main pre=false
elif [[ $tag =~ ^v$n\.$n\.$n-(alpha|beta|rc)\.$n$ ]]; then
	branch=alpha pre=true
else
	echo "!! '$tag' is not a version like v1.2.0 or v1.2.0-beta.1" >&2
	exit 1
fi
if ! git merge-base --is-ancestor "$tag^{commit}" "origin/$branch"; then
	echo "!! $tag must point to a commit on $branch" >&2
	exit 1
fi
echo "prerelease=$pre"
