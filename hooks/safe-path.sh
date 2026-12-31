# Prints the PATH for the hook that starts the guard with python3. A project can bring its own python3, for example in a virtual
# environment, and it must not run in place of the guard. So the system's own folders come first, whatever PATH says. Only if they
# have no Python that can run the guard, PATH is used, without the project's folders.
# The client names the project in the environment; $1 is the folder that the hook was started in.
standard="/opt/homebrew/bin /usr/local/bin /usr/bin /bin /run/current-system/sw/bin /home/linuxbrew/.linuxbrew/bin"
# Where the links in those folders usually lead. Another place is only used if it is not the project's.
usual="/opt/homebrew /usr/local/Cellar /usr/local/opt /usr/local/Frameworks /usr/bin /usr/lib /usr/libexec /Library /nix/store /etc/alternatives /home/linuxbrew"
unset CDPATH DEVELOPER_DIR  # Apple's python3 starts what it finds in DEVELOPER_DIR
search=$PATH
PATH=/usr/bin:/bin:/run/current-system/sw/bin  # nothing the project brings is started here
newline='
'
real=
resolve() {  # sets $real to folder $1 without links, or to nothing. The dot keeps line breaks at the end of a name
  real=$(cd -P "$1" 2>/dev/null && pwd -P && echo .)
  real=${real%"$newline".}
}
resolve "${0%/*}"
here=$real
began=$1

first_line() {  # of file $1. No more than it needs: a project's file can be endless
  line=$(head -c 4096 "$1" 2>/dev/null)
  line=${line%%"$newline"*}
}
within() {  # is folder $1 the folder $2, or in it?
  d=$1
  while :; do
    [ "$d" -ef "$2" ] && return 0
    case $d in */?*) d=${d%/*}; d=${d:-/} ;; *) return 1 ;; esac
  done
}
resolve "${HOME:-/}"
home=$real

# The project's folders, root_1 to root_$count: where it was opened, the repository around it, and all worktrees of that.
count=0
looked=0
add() {
  case $1 in ""|/) return ;; esac
  n=0
  while [ $n -lt $count ]; do
    n=$((n + 1))
    eval "root=\$root_$n"
    [ "$1" = "$root" ] && return
  done
  count=$((count + 1))
  eval "root_$count=\$1"
}
stores=0
add_checkouts() {  # of the git folder $1, once
  n=0
  while [ $n -lt $stores ]; do
    n=$((n + 1))
    eval "store=\$store_$n"
    [ "$1" = "$store" ] && return
  done
  stores=$((stores + 1))
  eval "store_$stores=\$1"
  case $1/ in */.git/*) main=$1/; resolve "${main%%/.git/*}/"; add "$real" ;; esac
  for file in "$1"/worktrees/*/gitdir; do
    [ -f "$file" ] || continue
    looked=$((looked + 1))
    # too many to look at before the client stops waiting: only the start script is left, which blocks the call
    if [ $looked -gt 300 ]; then printf '%s' "$here/start"; exit 0; fi
    first_line "$file"
    case $line in /*) ;; *) line=${file%/*}/$line ;; esac
    resolve "${line%/.git}"
    add "$real"
  done
}
find_project() {  # sets the roots
  for start in "$CLAUDE_PROJECT_DIR" "$GEMINI_PROJECT_DIR" "$began"; do
    case $start in ?:[\\/]*|/*) ;; *) continue ;; esac  # Git Bash also takes C:\
    while [ ! -d "$start" ]; do  # it may be gone
      case $start in */?*) start=${start%/*}; start=${start:-/} ;; *) start=/ ;; esac
    done
    resolve "$start"
    add "$real"
    folder=$real
    while [ -n "$folder" ] && [ "$folder" != / ]; do
      if [ -e "$folder/.git" ] && ! within "$home" "$folder"; then
        add "$folder"
        if [ -f "$folder/.git" ]; then
          first_line "$folder/.git"
          line=${line#gitdir: }
          case $line in /*) ;; *) line=$folder/$line ;; esac
          add_checkouts "${line%/worktrees/*}"
        else
          add_checkouts "$folder/.git"
        fi
      fi
      folder=${folder%/*}
    done
  done
}

look() {  # sets $inside if folder $1 is the project's. What the user installed in a home folder inside the project is not
  n=0
  while [ $n -lt $count ]; do
    n=$((n + 1))
    eval "root=\$root_$n"
    [ "$1" -ef "$root" ] && inside=1
  done
  [ -n "$inside" ] && [ "$1" -ef "$home" ] && inside=
}
of_project() {  # is program $1 in the project, or does a link in the project lead to it? Follows the path step by step
  rest=${1#/}
  at=
  inside=
  links=0
  while [ -n "$rest" ]; do
    step=${rest%%/*}
    case $rest in */*) rest=${rest#*/} ;; *) rest= ;; esac
    case $step in ""|.) continue ;; esac
    if [ "$step" = .. ] || [ -L "$at/$step" ]; then
      [ -n "$inside" ] && return 0
      links=$((links + 1))
      [ $links -gt 40 ] && return 0
      if [ "$step" = .. ]; then
        resolve "$at/.."
        to=$real
      else
        to=$(readlink "$at/$step" && echo .) || return 0
        to=${to%"$newline".}
        case $to in /*) ;; *) to=$at/$to ;; esac
      fi
      rest=${to#/}${rest:+/$rest}  # from the top again, so that every folder on the way is seen
      at=
      inside=
      continue
    fi
    at=$at/$step
    look "$at"
  done
  [ -n "$inside" ]
}

is_usual() {  # does every link from $1 lead to a usual place?
  file=$1
  links=0
  while [ -L "$file" ]; do
    links=$((links + 1))
    [ $links -gt 40 ] && return 1
    to=$(readlink "$file") || return 1
    case $to in /*) ;; *) to=${file%/*}/$to ;; esac
    resolve "${to%/*}/"
    file=$real/${to##*/}
    for place in $usual; do
      case $file in "$place"/*) continue 2 ;; esac
    done
    return 1
  done
}

for system in $standard; do
  [ -x "$system/python3" ] || continue
  # without the developer tools, this one only opens a window that offers them
  if [ "$system" = /usr/bin ] && [ -x /usr/bin/xcode-select ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then continue; fi
  if ! is_usual "$system/python3"; then
    [ $count = 0 ] && find_project
    of_project "$system/python3" && continue
  fi
  if (cd / && "$system/python3" -I -S -c 'import sys; sys.exit(sys.version_info < (3, 9))') </dev/null >/dev/null 2>&1; then
    printf '%s' "$here/start:$system:/usr/bin:/bin"
    exit 0
  fi
done

[ $count = 0 ] && find_project
keep=
set -f
IFS=:
for folder in $search; do
  case $folder in /*) ;; *) continue ;; esac
  [ -d "$folder" ] || continue
  of_project "$folder/python3" && continue
  keep=$keep:$folder
done
printf '%s' "$here/start$keep"
