#!/usr/bin/env bash
# The single definition of "the recipe this image was built from".
#
# `scripts/build.sh` stamps this hash into each image as `org.atl.recipe`, and
# the scanner compares the label against this same function. Both callers
# source this file, so the two hashes cannot drift apart through a change made
# to only one copy.
#
#   . "$(dirname "$0")/recipe_hash.sh"   # then: recipe_hash <Dockerfile>
#
# The subject is the Dockerfile, its parser directives (`# syntax=`, which
# selects the build frontend, in any letter case), every local file a COPY or
# ADD brings in, including the sources on a backslash-continued line, and the
# build context's `.dockerignore` (or `Dockerfile.dockerignore`), which decides
# which of those files COPY sends.
#
# The Dockerfile alone does not describe what an image ships. Each gate's
# Dockerfile carries `COPY wrapper.py ./wrapper.py`, and the wrappers enforce
# the limits of the hop below them and decide refusals. The edge also copies
# `nginx.conf` and the whole of `site/`, which SECURITY.md names as the part
# that runs in a visitor's browser. Hashing the copied files means an edit
# that weakens a refusal or rewrites the page changes the digest.
#
# Two inputs are left out of the hash:
#   - `COPY --from=<stage>` sources. Those are made inside the build, by
#     instructions in the Dockerfile text and so already in this digest: a
#     clone at the commit `ARG SERVICE_REF` names, a package install, or a
#     script this function hashes. Those files do not exist on the host. An
#     `ADD` of a URL is the same case: the URL is in the hashed text.
#   - comment lines and blank lines in the Dockerfile, so a comment-only edit
#     does not read as a new recipe. A comment line is one whose first
#     non-blank character is `#`, which is Docker's own rule; a `#` later on a
#     line is text the build reads, so it is hashed. Copied files are hashed
#     whole, comments included, because a comment in `wrapper.py` is content
#     the image ships.
#
# A `RUN --mount` of type bind (the type a mount has when it names none)
# without `from=` reads files from the context that no COPY names, and a
# heredoc (`<<`) writes text into the image whose `#` lines are content, not
# comments. Both are refused rather than left out of the hash. So is a flag of
# RUN, COPY or ADD written with a quote, a backslash or a blank: only its plain
# form is read here.
#
# A missing copy source is an error, not an empty hash. If a Dockerfile names
# a file that is not on disk, this returns non-zero and prints to stderr, so
# an unbuildable tree never matches the label of whatever was built last. A
# file that cannot be read and a tool that fails are errors too.

# grep over standard input: its lines, or nothing when none match. Fails when
# grep itself did, which is not the same as finding nothing.
_recipe_grep() {
  local out rc
  out="$(grep "$@")"; rc=$?
  [ "$rc" -le 1 ] || { echo "recipe_hash: grep failed ($rc)" >&2; return 1; }
  printf '%s' "$out"
}

# Refuses a flag of an instruction that is not in its plain form. Docker takes
# quotes and backslashes out of one, reads a quoted blank as part of it, and
# ends the flags at a bare `--`; a variable in `--from` can name nothing.
_recipe_plain_flag() {
  if [[ ! "$2" =~ ^--[a-z][a-z-]*(=[][A-Za-z0-9_.,:/=@+%~\$\{\}-]*)?$ || "$2" == --from=*'$'* ]]; then
    echo "recipe_hash: $1 uses the flag $2, and this function reads a flag only" \
         "in its plain form: --name or --name=value, the value of letters," \
         "digits and []_.,:/=@+%~\${}-, and no variable in --from." >&2
    return 1
  fi
}

recipe_hash() {
  local df="$1" dir src f
  # No pathname expansion in here: the word split below would otherwise expand
  # a glob against the caller's directory before the glob check could see it.
  # `local -` restores the caller's options when the function returns.
  local -
  set -f
  # The caller's IFS would decide what a word is, and its variables would be
  # overwritten by the loops below.
  local IFS=$' \t\n' line a e joined found
  # Exported, so the tools below read bytes and sort in one order whatever
  # locale the caller runs in: the digest is built from `find | sort`.
  local -x LC_ALL=C
  # An exported CDPATH would send `cd` elsewhere and make it print where.
  dir="$(CDPATH='' cd -- "$(dirname -- "$df")" >/dev/null && pwd)" || return 1
  [ -f "$df" ] || { echo "recipe_hash: no such Dockerfile: $df" >&2; return 1; }
  [ -r "$df" ] || { echo "recipe_hash: $df cannot be read" >&2; return 1; }

  # Pass 1: collect and validate, outside any subshell.
  # A `return` inside `cmd | while read ...` returns from the subshell the
  # pipeline created, not from this function. Everything that can refuse
  # happens here, in the function's own shell, fed by `<<<`, which creates no
  # subshell. A refusal therefore makes the function return non-zero and print
  # no digest. No check here is `... | grep -q`: grep stops at its first match,
  # the writer is killed by SIGPIPE, and under the caller's `pipefail` a match
  # would read as none.
  local sources=()
  local ignore
  for ignore in "$dir/.dockerignore" "$dir/${df##*/}.dockerignore"; do
    [ -e "$ignore" ] && sources+=("$ignore")
  done
  # Docker and the tools below disagree about where a carriage return, a form
  # feed or another control character ends a word or a line.
  found="$(_recipe_grep -naE $'[\x01-\x08\x0b-\x1f\x7f]' < "$df")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df holds a control character on line ${found%%:*}. Remove it." >&2
    return 1
  fi
  # `escape=\` names the default, and a longer value is prose in a comment.
  found="$(_recipe_grep -iE '^[[:space:]]*#[[:space:]]*escape[[:space:]]*=[[:space:]]*[^\[:space:]][[:space:]]*$' < "$df")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df sets an escape directive, which changes how lines" \
         "continue; this function reads backslash continuations only." >&2
    return 1
  fi
  # Docker drops a byte order mark, and the checks below would not.
  IFS= read -r line < "$df"
  if [[ "$line" == $'\xef\xbb\xbf'* ]]; then
    echo "recipe_hash: $df starts with a byte order mark. Remove it." >&2
    return 1
  fi
  # Docker reads a directive only above the first comment, blank line or
  # instruction, past a shebang on the first; anywhere else it is a comment
  # that looks like one.
  found="$(awk 'NR == 1 && /^#!/ { next }
                tolower($0) ~ /^[[:space:]]*#[[:space:]]*(syntax|check)[[:space:]]*=/ { if (past) print; next }
                { past = 1 }' "$df")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df has a syntax or check directive below its first line" \
         "of another kind, where Docker reads it as a comment. Move or remove it." >&2
    return 1
  fi
  # The instructions, one to a line, joined as Docker joins them: a line goes
  # on when it ends in a single backslash, nothing is put between the two
  # parts, and a comment or blank line between them is not part of either.
  joined="$(awk '/^[[:space:]]*#/ || (more && /^[[:space:]]*$/) { next }
                 { more = /(^|[^\\])\\[[:space:]]*$/; if (more) sub(/\\[[:space:]]*$/, "")
                   printf "%s%s", $0, (more ? "" : "\n") }' "$df")" || return 1
  [ -n "$joined" ] || { echo "recipe_hash: $df holds no instruction" >&2; return 1; }
  found="$(_recipe_grep -iE '^[[:space:]]*ONBUILD[[:space:]]' <<< "$joined")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df uses ONBUILD, whose instruction runs in a later" \
         "build and is not read here. Write the instruction where it runs." >&2
    return 1
  fi
  # Docker looks for a heredoc in each word by itself, before the shell reads
  # it: digits, `<<` and a delimiter. So a shift in arithmetic is set aside only
  # where that word cannot be one: `$((1<<2))` with no blank, quote or
  # parenthesis inside, and `<<` between blanks. Any other `<<` not part of
  # `<<<` is read as opening a heredoc, whatever its delimiter, one inside quotes included.
  found="$(sed -E 's/\$\(\([^)("'"'"'[:space:]]*\)\)//g
                   :shift
                   s/(\$\(\([^)("'"'"']*[[:space:]])<<([[:space:]][^)("'"'"']*\)\))/\1\2/; t shift' <<< "$joined")" || return 1
  found="$(_recipe_grep -E '(^|[^<])<<-?[[:space:]]*[^<[:space:]]' <<< "$found")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df holds a << read as a heredoc, whose lines this function" \
         "would read as Dockerfile comments. Copy a file instead, or extend this function." >&2
    return 1
  fi
  # Docker also skips blanks outside ASCII before an instruction's name; the
  # searches below would not find the instruction behind one.
  found="$(_recipe_grep -vE '^[[:space:]]*([A-Za-z]|$)' <<< "$joined")" || return 1
  if [ -n "$found" ]; then
    echo "recipe_hash: $df has a line that does not start with an instruction's" \
         "name: $found" >&2
    return 1
  fi
  local mounts='' mount opts kv mtype mfrom
  found="$(_recipe_grep -iE '^[[:space:]]*RUN[[:space:]]' <<< "$joined")" || return 1
  while read -r line; do
    [ -n "$line" ] || continue
    set -- $line
    shift
    # A flag is one only before the command; `echo --mount=x` is not.
    while [[ "${1-}" == --* ]]; do
      _recipe_plain_flag "$df" "$1" || return 1
      [[ "$1" == --mount=* ]] && mounts+="$1"$'\n'
      shift
    done
    # A blank outside ASCII is part of a word here and a blank to Docker,
    # which could then read a flag after it.
    if [[ "${1-}" =~ ^($'\xc2'[$'\x85\xa0']|$'\xe1\x9a\x80'|$'\xe2\x80'[$'\x80'-$'\x8a\xa8\xa9\xaf']|$'\xe2\x81\x9f'|$'\xe3\x80\x80') ]]; then
      echo "recipe_hash: $df has a blank outside ASCII before the command or a flag of RUN" >&2
      return 1
    fi
  done <<< "$found"
  while read -r mount; do
    [ -n "$mount" ] || continue
    opts="${mount#--mount=}"
    if [[ "$opts" == *'$'* ]]; then
      echo "recipe_hash: $df uses RUN $mount, whose variable this function does" \
           "not read. Write the mount out." >&2
      return 1
    fi
    mtype=bind; mfrom=
    IFS=, read -ra kv <<< "$opts"
    # BuildKit reads a key and a type in any case, and an empty `from=` names
    # no source, so the mount still reads the context.
    for e in "${kv[@]}"; do
      case "${e,,}" in
        type=*) mtype="${e#*=}"; mtype="${mtype,,}" ;;
        from=) mfrom= ;;
        from=*) mfrom=1 ;;
      esac
    done
    if [ "$mtype" = bind ] && [ -z "$mfrom" ]; then
      echo "recipe_hash: $df uses RUN $mount, which reads the context without a" \
           "COPY this function hashes. Copy the files, or extend this function." >&2
      return 1
    fi
  done <<< "$mounts"
  local keyword from exclude
  found="$(_recipe_grep -iE '^[[:space:]]*(COPY|ADD)[[:space:]]' <<< "$joined")" || return 1
  while read -r line; do
    [ -n "$line" ] || continue
    set -- $line
    keyword="${1,,}"
    shift
    # Flags stand before the paths; a later word that begins with two hyphens is a path.
    from='' exclude=''
    while [[ "${1-}" == --* ]]; do
      case "$1" in
        --from=*) from="${1#--from=}" ;;
        --exclude|--exclude=*) exclude="$1"; shift; continue ;;
      esac
      _recipe_plain_flag "$df" "$1" || return 1
      shift
    done
    # An empty --from= names no stage, so the copy still reads the context.
    [ -z "$from" ] || continue
    # A copy that excludes some of its sources would be hashed whole, so the
    # digest would not describe what the image holds.
    if [ -n "$exclude" ]; then
      echo "recipe_hash: $df uses COPY $exclude, which this function does not" \
           "read. Name the files to copy, or extend this function." >&2
      return 1
    fi
    local args=("$@")
    # A `#` after an instruction is not a comment to Docker, so a token
    # starting with one is a path this function would misread; and a JSON
    # form is refused whatever its spacing, a single token included.
    for a in "${args[@]}"; do
      case "$a" in
        '['*|*'"'*|"'"*)
          echo "recipe_hash: $df uses a COPY form this parser does not read" \
               "($a). Supported: plain, unquoted, space-separated paths." >&2
          return 1 ;;
        '#'*)
          echo "recipe_hash: $df has a COPY token starting with # ($a), which" \
               "Docker reads as a path, not a comment. Remove it." >&2
          return 1 ;;
      esac
    done
    local n=${#args[@]}
    if [ "$n" -lt 2 ]; then
      echo "recipe_hash: $df has a COPY or ADD without a source and a" \
           "destination ($line)." >&2
      return 1
    fi
    local i=0
    while [ $i -lt $((n-1)) ]; do
      # A COPY form this parser cannot read is refused by name. `set --`
      # word-splits, so the JSON form `COPY ["a","b"]`, a quoted path with
      # spaces, and a heredoc `COPY <<EOF` all arrive here as broken tokens.
      # None is used by any Dockerfile in this tree. The message names the
      # unsupported form instead of reporting a file called `["a",` as
      # missing.
      case "${args[$i]}" in
        '['*|*'"'*|"'"*|'<<'*)
          echo "recipe_hash: $df uses a COPY form this parser does not read" \
               "(${args[$i]}). Supported: plain, unquoted, space-separated" \
               "paths. Rewrite the COPY, or extend this function." >&2
          return 1 ;;
      esac
      # A glob is refused, not resolved. `set --` performs pathname
      # expansion against the caller's working directory, not the
      # Dockerfile's, so `COPY src/*.py /app/` would hash files next to the
      # caller. This check refuses any glob by name, whatever directory the
      # caller runs from.
      case "${args[$i]}" in
        *'*'*|*'?'*|*'['*)
          echo "recipe_hash: $df copies a glob (${args[$i]}). This function" \
               "resolves paths relative to the Dockerfile, and a glob would" \
               "expand against the caller's directory instead. Name the" \
               "files, or extend this function." >&2
          return 1 ;;
      esac
      # An ADD of a URL or of a git address, user@host: with a host of
      # letters, digits, "-" and ".", as Docker reads one; COPY fetches
      # neither, and anything else is a path.
      if [ "$keyword" = add ] &&
         [[ "${args[$i]}" =~ ^((https?|git|ssh)://|[A-Za-z0-9_-]+@[A-Za-z0-9.-]+:) ]]; then
        i=$((i+1)); continue
      fi
      # Docker reads a variable, and a `..` as the context's own root; this
      # function would hash another file.
      case "/${args[$i]}/" in
        *'$'*|*/../*)
          echo "recipe_hash: $df copies ${args[$i]}, and this function reads no" \
               "variable or .. in a path. Name the file." >&2
          return 1 ;;
      esac
      src="$dir/${args[$i]}"
      if [ ! -e "$src" ]; then
        echo "recipe_hash: $df copies ${args[$i]}, which is not on disk" >&2
        return 1
      fi
      sources+=("$src")
      i=$((i+1))
    done
  done <<< "$found"

  # Pass 2: hash. The instructions, then one line for each file and directory
  # copied. A tool that fails here fails the function.
  local text manifest
  text="$(sed -E '/^[[:space:]]*#[[:space:]]*(syntax|escape|check)[[:space:]]*=/Ib; /^[[:space:]]*#/d' "$df")" || return 1
  text="$(_recipe_grep -v '^[[:space:]]*$' <<< "$text")" || return 1
  manifest="$(
    set -o pipefail
    for src in "${sources[@]}"; do
      # `find | sort` makes a directory deterministic; a single file is one
      # line. The path is printed RELATIVE to the Dockerfile's directory so
      # the digest does not move with the checkout location. `-L` follows
      # symlinks: COPY follows a symlink named as its source and copies its
      # target, so without `-L` a symlinked source would add nothing and a
      # change to its target would not move the digest. A link inside a
      # copied directory is copied as the link itself, so it is also read by
      # its target text, and a link that resolves to nothing by that alone.
      # Each file is read by its mode and content and each directory by its
      # mode, so a mode change or a new empty directory moves the digest.
      # NUL-separated, so a name ending in a space or holding a newline is
      # read whole.
      find -L "$src" \( -type f -o -type l -o -type d \) -print0 | sort -z | while IFS= read -r -d '' f; do
        if [ -L "$f" ] && [ "$f" != "$src" ]; then
          a="$(readlink "$f")" || exit 1
          printf '%s link %s\n' "${f#"$dir"/}" "$a"
        fi
        if [ -d "$f" ]; then
          a="$(stat -L -c %a "$f")" || exit 1
          printf '%s dir %s\n' "${f#"$dir"/}" "$a"
        elif [ -e "$f" ]; then
          a="$(stat -L -c %a "$f")" && e="$(sha256sum < "$f")" || exit 1
          printf '%s %s %s\n' "${f#"$dir"/}" "$a" "${e%% *}"
        fi
      done || exit 1
    done
  )" || { echo "recipe_hash: a file $df copies could not be read" >&2; return 1; }
  found="$(set -o pipefail; printf '%s\n' "$text" ${manifest:+"$manifest"} | sha256sum)" \
    || { echo "recipe_hash: the hash of $df could not be computed" >&2; return 1; }
  printf '%s\n' "${found%% *}"
}
