#!/usr/bin/env bash
# Claude Code の PreToolUse フック（.claude/settings.json から呼ばれる）。
#
# Claude が `git commit` / `git push` を実行する直前に gitleaks でシークレット混入を検査し、
# 見つかればコマンドを止める（exit 2。理由は Claude に返る）。GHAS の push protection の代わり。
#   * commit 前: コミットされうる変更すべて（ステージ済み・未ステージ・未追跡の新規ファイル）。
#                `git add new.py && git commit` のように同じコマンドで追加するファイルも、
#                フックの時点ではまだ未追跡なので、一時的なインデックスに全部載せて検査する
#                （本物のインデックスには触らない）
#   * push 前  : push しようとしているコミットのうち、push 先のリモートにまだ無いもの
#                （push 先が URL などで特定できなければ、push する全コミット）
# 検査する場所は、コマンド中の `cd <dir>`・`git -C <dir>`・`--git-dir` / `--work-tree`
# （GIT_DIR / GIT_WORK_TREE 環境変数を含む。前の文での export・代入・unset、env コマンドも追う）を追って決める
# （別の worktree や別のリポジトリでのコミットを、プロジェクトのディレクトリと取り違えない）。
# 変数で組み立てたパスなど解決できない場所は、検査できないので止める。
# 限界: eval や別スクリプトの中で実行される git は追えない（git と commit / push の文字が
#       コマンド中にあれば、作業ディレクトリでの commit / push として検査はする）。
#       別名でコピーした git の実行ファイル（cp /usr/bin/git /tmp/vcs など）も追えない
#       （最後の砦は CI の security.yml）。python や node などのスクリプトの中から実行される git も追えない。
#       実行するコマンドが変数で決まる（$g $p）ものと、中身が実行時に決まる eval は止める。フックはコマンドの実行前に一度だけ動くので、同じコマンドの中で
#       commit より前にファイルを書き換える文があると書き換え後の内容を検査できない。その場合は止めて、
#       書き換えと commit を分けて実行してもらう。git のエイリアスは展開して追い、! で始まるシェルの
#       エイリアスは中身を追えないので止める。
# また、フックと検査設定（.claude ディレクトリ全体、.gitleaks.toml、.gitleaksignore）に触れるコマンドは、
# 読むだけと分かるもの以外は確認を求める（settings.json の ask は Edit ツールにしか効かないため）。
# 限界: eval や printf %b など、実行時に名前を組み立てる書き方は追えない（$'…' の ANSI-C 引用と
#       コマンド置換を含むコマンドは、読むだけと扱わず念のため確認を求める）。
# 除外は .gitleaks.toml / .gitleaksignore（security.yml と共通）。
#
# gitleaks は版を固定する。PATH にあっても使わず、版と SHA-256 を固定した公式バイナリを
# 取得してキャッシュする（版は .github/workflows/security.yml の GITLEAKS_VERSION と揃える。更新時は両方）。
# 検査できない状態（取得失敗、gitleaks のエラー、コマンドを解析できないなど）では、安全側に倒してコマンドを止める。
# フック自体がタイムアウトすると Claude Code はコマンドを通してしまうので、取得と検査の全体に
# フックのタイムアウト（settings.json の 120 秒）より短い期限（100 秒）を付け、超えたら止める。
set -uo pipefail
DEADLINE=$((SECONDS + 100))

GITLEAKS_VERSION=8.30.1
LEAK_EXIT=99   # gitleaks が「検出あり」で返す終了コード。これ以外の失敗はエラーとして扱う
# macOS 標準の bash 3.2 でも動くよう、連想配列は使わない
gitleaks_sha256() {
  case "$1" in
    linux_x64)    echo 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    linux_arm64)  echo e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
    darwin_x64)   echo dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709 ;;
    darwin_arm64) echo b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
  esac
}

block() { echo "secret-guard: $*" >&2; exit 2; }

# フックが想定外に落ちると（set -u の未定義変数など）終了コード 1 になり、Claude Code は
# コマンドを通してしまう。0（通す）と 2（止める）以外で終わったら、止める側に寄せる。
tmp_index=""
tmp_out=""
tmp_cmd=""
on_exit() {
  local rc=$?
  [ -n "$tmp_index" ] && rm -f "$tmp_index"
  [ -n "$tmp_out" ] && rm -f "$tmp_out" "$tmp_out.dirs"
  [ -n "$tmp_cmd" ] && rm -f "$tmp_cmd"
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
    echo "secret-guard: フックが異常終了（終了コード ${rc}）したため、念のため止めました。" >&2
    exit 2
  fi
}
trap on_exit EXIT

input=$(cat) || block "フックへの入力を読み取れなかったため、念のため止めました。"

# 通す。フックや検査設定を書き換えうるコマンドなら、通す代わりに確認を求める（検査で止める場合は block が優先）
ASK=""
allow() {
  if [ -n "$ASK" ]; then
    printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"secret-guard: フックまたはシークレット検査の設定（.claude ディレクトリ、.gitleaks.toml、.gitleaksignore）を書き換える・消す可能性がある操作です。内容を確認してから許可してください。"}}'
  fi
  exit 0
}

# Bash 以外（Write / Edit / MultiEdit / NotebookEdit）から呼ばれたときは、編集するファイルが
# フックや検査設定なら確認を求める（settings.json の ask ルールに加えた二重の守り）
tool_name=$(printf '%s' "$input" | sed -nE 's/.*"tool_name"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' | head -1)
if [ -n "$tool_name" ] && [ "$tool_name" != Bash ]; then
  if command -v python3 >/dev/null 2>&1; then
    fpath=$(printf '%s' "$input" | python3 -c 'import json,sys; t=json.load(sys.stdin).get("tool_input") or {}; print(t.get("file_path") or t.get("notebook_path") or "")') \
      || block "フックへの入力を解析できなかったため、念のため止めました。"
  else
    fpath=$input
  fi
  printf '%s' "$fpath" | grep -Eq '\.claude([^A-Za-z0-9_-]|$)|\.gitleaks(\.toml|ignore)' && ASK=1
  allow
fi

# 文字列での絞り込みはしない（git co""mmit や g\it のように引用符・バックスラッシュで語を分けると
# すり抜けるため）。すべてのコマンドを shlex で字句に分けてから判断する。
# python3 が無い環境だけは、git と commit / push の文字があれば止め、無ければ通す
if ! command -v python3 >/dev/null 2>&1; then
  # 解析できないので、commit / push の語があれば（git の語が無くても。エイリアスや別名の git かもしれない）止める
  printf '%s' "$input" | grep -Eqi 'commit|push' \
    && block "python3 が無いため、コマンドを解析できず念のため止めました。"
  # フックと検査設定（.claude ディレクトリ、.gitleaks.toml、.gitleaksignore）に触れるコマンドは確認を求める
  printf '%s' "$input" | grep -Eq '\.claude([^A-Za-z0-9_-]|$)|\.gitleaks(\.toml|ignore)' && ASK=1
  allow
fi

# コマンドを解析して、検査対象を 1 行 1 件で出す:
#   commit<TAB><work tree><TAB><git dir（指定なしは -）>
#   push<TAB><work tree><TAB><git dir><TAB><push する元の ref（空白区切り）><TAB><push 先（リモート名 / URL / 指定なしは -）>
#   unresolved<TAB><解決できなかったパス>
#   ask<TAB>-（フックや検査設定を書き換えうるので、確認を求める）
# エイリアスの確認（git config の呼び出し）に使ってよい秒数。検査のための時間を残す
targets=$(printf '%s' "$input" | SG_BUDGET=$((DEADLINE - SECONDS - 60)) python3 -c '
import json, os, re, shlex, sys

data = json.load(sys.stdin)
cmd = (data.get("tool_input") or {}).get("command") or ""
cwd = data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
out = []

VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")

def resolve(base, path, env=None):
    """パスの $VAR と ~ を展開する。コマンドの中で代入・export された値（env / shell_env）を優先し、
    無ければフック自身の環境変数を使う（HOME=/x && cd $HOME をフックの実 HOME と取り違えない）。
    決められない変数（$(...) で作った値、未定義など）が残れば unresolved として止める"""
    vals = dict(os.environ)
    vals.update(shell_vars)
    vals.update(shell_env)
    vals.update(env or {})
    vals = {k: v for k, v in vals.items() if v is not None}
    def sub(m):
        name = m.group(1) or m.group(2)
        return vals[name] if name in vals else m.group(0)
    p = VAR.sub(sub, path)
    if p == "~" or p.startswith("~/"):
        p = vals.get("HOME", "~") + p[1:]
    if "$" in p or p.startswith("~"):
        out.append("unresolved\t" + path)
    return os.path.normpath(os.path.join(base, p))

# git のグローバルオプションのうち、値を次の引数で取るもの
GIT_OPTS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"}
# git push のオプションのうち、値を次の引数で取るもの
PUSH_OPTS_WITH_ARG = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}

def push_sources(args):
    positional, refs, i, repo, delete = [], [], 0, "", False
    while i < len(args):
        a = args[i]
        if a in ("--delete", "-d"):           # ブランチの削除。何も転送しない
            delete = True
        elif a == "--mirror":                 # ブランチだけでなくタグ・notes なども全部送る
            refs.append("--all")
        elif a in ("--all", "--branches"):
            refs.append("--branches")
        elif a == "--tags":
            refs.append("--tags")
        elif a == "--repo" and i + 1 < len(args):
            repo = args[i + 1]; i += 1
        elif a.startswith("--repo="):
            repo = a.split("=", 1)[1]
        elif a in PUSH_OPTS_WITH_ARG:
            i += 1
        elif not a.startswith("-"):
            positional.append(a)
        i += 1
    for spec in positional[1:]:            # 先頭はリモート名
        src = spec.lstrip("+").split(":", 1)[0]
        if src:                            # ":branch"（削除）は検査するものが無い
            refs.append(src)
    # 位置引数がある場合は、--repo より位置引数の先頭が push 先になる（git の仕様。--repo=x main は main が宛先）
    remote = positional[0] if positional else repo
    if delete or (positional[1:] and not refs):
        return [], remote                  # 削除だけ（--delete や :branch）。検査するものが無い
    return (refs or ["HEAD"]), remote

# git の向き先を変える環境変数。コマンドの前の文で export されたものは、後の git に効くので追う。
# export していない代入（GIT_DIR=x だけの文、-x の無い declare など）は、その変数が既に export
# されていれば git に効き、されていなければ効かない。フックからはどちらか確かめられないので、
# 両方の場所を検査する（maybe_env）。$VAR の展開には export の有無に関係なく使う（shell_vars）
GIT_ENV_KEYS = ("GIT_DIR", "GIT_WORK_TREE")
shell_env = {k: os.environ[k] for k in GIT_ENV_KEYS if os.environ.get(k)}
shell_vars, maybe_env = {}, {}

def var_value(m):
    """$VAR の値。コマンド中で代入した値（空文字列も含む）があればそれ、unset 済みなら空、知らなければ $VAR のまま"""
    name = m.group(1) or m.group(2)
    if name not in shell_vars:
        return m.group(0)
    v = shell_vars[name]
    return "" if v is None else v

def expand(v):
    """分かっている変数（コマンド中で代入したもの）を展開する。分からないものは $ のまま残す"""
    return VAR.sub(lambda m: var_value(m), v)

def assign(k, v, exported):
    v = expand(v)
    shell_vars[k] = v
    if k in GIT_EXEC_ENV:      # export（または export 済みかもしれない代入）は以降の git に効く
        exec_env[0] = True
    if k not in GIT_ENV_KEYS:
        return
    if exported or k in shell_env:   # export 済みの変数への代入は、そのまま git に効く
        shell_env[k] = v
        maybe_env.pop(k, None)
    else:
        maybe_env[k] = v
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# フックと検査設定。これらに触れるコマンドは、読むだけと分かるもの以外は確認を求める
PROTECTED = re.compile(r"\.claude(?![A-Za-z0-9_-])|\.gitleaks(?:\.toml|ignore)")
READONLY = {"cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ls", "stat", "file", "wc",
            "diff", "cmp", "uniq", "cut", "tr", "jq", "echo", "printf", "pwd", "cd", "pushd", "popd",
            "true", "false", "test", "[", "which", "type", "shellcheck", "md5sum", "sha256sum", "shasum",
            "basename", "dirname", "realpath", "readlink", "nl", "column", "tree", "du", "df", "date"}
GIT_READONLY = {"diff", "show", "log", "status", "blame", "ls-files", "ls-tree", "grep", "add", "commit", "push",
                "fetch", "rev-parse", "rev-list", "cat-file", "describe", "shortlog", "branch", "remote", "tag"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
GIT_EXEC_ENV = {"GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
                "GIT_ASKPASS", "GIT_PROXY_COMMAND", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"}
REDIRECTS = {">", ">>", ">|", "&>", "&>>", ">&", "<>"}
readonly_ok = [True]
exec_env = [False]
wrote = [False]
NON_WRITE = {"export", "unset", "declare", "typeset", "local", "readonly", "mkdir", "cd", "pushd", "popd", "set"}
touches = [False]

PROTECTED_NAMES = (".claude", ".gitleaks.toml", ".gitleaksignore")

def may_name_protected(tok):
    """ブレース展開（.claud{e,}）やグロブ（.cl?ude）で、保護対象の名前になりうるか"""
    import fnmatch
    cands = [tok]
    for _ in range(8):                       # 単純な {a,b} を展開する（入れ子は外側から）
        nxt = []
        for c in cands:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", c)
            if m:
                nxt += [c[:m.start()] + part + c[m.end():] for part in m.group(1).split(",")]
            else:
                nxt.append(c)
        if nxt == cands:
            break
        cands = nxt[:64]
    for c in cands:
        if PROTECTED.search(c):
            return True
        for comp in c.split("/"):
            # 既定ではグロブはドットで始まる名前に一致しないので、パターンもドットで始まるものだけ見る
            if comp.startswith(".") and any(ch in comp for ch in "*?["):
                if any(fnmatch.fnmatchcase(n, comp) for n in PROTECTED_NAMES):
                    return True
    return False

def writes_by_shell(seg):
    """リダイレクト（/dev/null と fd の複製以外）かコマンド置換で、何かを書き込みうるか"""
    if any("`" in t or "$(" in t for t in seg):
        return True
    for k, t in enumerate(seg):
        if t in REDIRECTS:
            nxt = seg[k + 1] if k + 1 < len(seg) else ""
            if nxt != "/dev/null" and not (t == ">&" and nxt.isdigit()):
                return True
    return False

def check_readonly(seg):
    """この文が、作業ツリーのファイルを書き換えない（読むだけ）と分かるか"""
    # コマンド置換（`…` / 引用符の中の $( … )）は中で何でも実行できる
    if any("`" in t or "$(" in t for t in seg):
        return False
    for k, t in enumerate(seg):
        if t in REDIRECTS:
            nxt = seg[k + 1] if k + 1 < len(seg) else ""
            if nxt != "/dev/null" and not (t == ">&" and nxt.isdigit()):   # 2>&1 だけが fd の複製（&> は書き込み）
                return False
    w = list(seg)
    while w and ASSIGN.match(w[0]):        # 先頭の環境変数の代入だけを除く（引数の x=y は残す）
        w = w[1:]
    if not w:
        return True
    cmd0 = os.path.basename(w[0])
    # 先頭の環境変数で、git にコマンドを実行させるもの（GIT_SSH_COMMAND など）
    if any(t.split("=", 1)[0] in GIT_EXEC_ENV for t in seg[:len(seg) - len(w)]):
        return False
    if cmd0 == "git":
        if exec_env[0]:
            return False                     # 前の文で GIT_SSH_COMMAND などを設定している
        i = 1
        while i < len(w) and w[i].startswith("-"):
            if w[i] == "-c" or w[i].startswith("--config-env"):
                return False                 # git -c core.sshCommand=… などでコマンドを実行できる
            i += 2 if w[i] in GIT_OPTS_WITH_ARG else 1
        if i < len(w) and any(a.startswith(("--upload-pack", "--receive-pack", "--exec", "--output", "--ext-diff"))
                              for a in w[i + 1:]):
            return False                     # fetch --upload-pack=<cmd> などはコマンドを実行・ファイルを書く
        return i >= len(w) or w[i] in GIT_READONLY
    if cmd0 == "sed":
        return not any(a.startswith("--in-place") or (a.startswith("-") and not a.startswith("--") and "i" in a) for a in w[1:])
    if cmd0 == "find":
        return not any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for a in w[1:])
    if cmd0 in SHELLS:
        return w[1:2] == ["-n"]            # 構文の確認だけ
    if cmd0 == "sort":                     # sort -o は出力先のファイルを書き換える
        return not any(a == "-o" or a.startswith("--output") or (a.startswith("-") and not a.startswith("--") and "o" in a) for a in w[1:])
    if cmd0 == "gh":
        # 見るだけのサブコマンドと、GET の gh api（-X / -f / -F / --input が無いもの）だけ
        if len(w) >= 3 and w[1] in ("pr", "issue", "run", "repo", "release", "workflow") \
                and w[2] in ("view", "list", "diff", "checks", "status"):
            return True
        if len(w) >= 2 and w[1] == "api":
            bad = {"-X", "--method", "-f", "-F", "--field", "--raw-field", "--input"}
            return not any(a in bad or any(a.startswith(b + "=") for b in bad) for a in w[2:])
        return False
    return cmd0 in READONLY

# よく使う git のサブコマンド（エイリアスの確認を省く）。エイリアスは組み込みの名前を上書きできない
KNOWN_SUBS = {"commit", "push", "add", "status", "diff", "log", "show", "fetch", "pull", "checkout", "switch",
              "branch", "merge", "rebase", "reset", "restore", "stash", "tag", "remote", "rev-parse", "rev-list",
              "config", "init", "clone", "worktree", "cherry-pick", "revert", "rm", "mv", "ls-files", "grep",
              "blame", "describe", "submodule", "apply", "am", "clean", "notes", "bisect", "reflog", "gc", "fsck"}

import time
ALIAS_DEADLINE = time.monotonic() + max(0, int(os.environ.get("SG_BUDGET") or "20"))

def git_config(where, gitdir, key):
    """リポジトリの設定値。無ければ None（確認できなければ止める）"""
    import subprocess
    left = ALIAS_DEADLINE - time.monotonic()
    if left <= 0:
        out.append("opaque\tgit の設定を確認する時間が足りません")
        return None
    cmd = ["git"] + (["--git-dir", gitdir] if gitdir else []) + ["config", "--get", key]
    try:
        r = subprocess.run(cmd, cwd=where if os.path.isdir(where) else None, capture_output=True, text=True,
                           timeout=min(5, left))
    except Exception:
        out.append("opaque\tgit の設定（" + key + "）を確認できませんでした")
        return None
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None

def git_alias(where, gitdir, name):
    """設定済みの git エイリアスの中身。無ければ None。
    フック全体の期限に収まるよう、使ってよい時間（SG_BUDGET）を超えたら確認できないとして止める"""
    import subprocess
    left = ALIAS_DEADLINE - time.monotonic()
    if left <= 0:
        out.append("opaque\tgit のエイリアスを確認する時間が足りません")
        return None
    cmd = ["git"] + (["--git-dir", gitdir] if gitdir else []) + ["config", "--get", "alias." + name]
    try:
        r = subprocess.run(cmd, cwd=where if os.path.isdir(where) else None, capture_output=True, text=True,
                           timeout=min(5, left))
    except Exception:
        out.append("opaque\tgit のエイリアス（" + name + "）を確認できませんでした")
        return None
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None

# サブディレクトリから実行しても、リポジトリのルートの .claude などを指すよう :/ を付ける
PROTECTED_PATHS = [":/.claude", ":/.gitleaks.toml", ":/.gitleaksignore"]

def protected_changes(where, gitdir, sub, args):
    """切り替え先・取り込む変更で、フックや検査設定（.claude など）の中身が変わるか。分からなければ変わるとみなす"""
    import subprocess
    if sub in ("pull", "am"):
        return True                                  # まだ手元に無い変更を取り込む
    if sub == "rebase" and any(a in ("--continue", "--abort", "--skip", "--quit") for a in args):
        return False                                 # 進行中の rebase の続き（新しい切り替え先は無い）
    refs = [("@{-1}" if a == "-" else a) for a in args if (not a.startswith("-") or a == "-") and a != "--"]
    if "--" in args:
        refs = [("@{-1}" if a == "-" else a) for a in args[:args.index("--")] if not a.startswith("-") or a == "-"]
    if sub in ("checkout", "switch"):
        if any(a in ("-b", "-B", "-c", "-C", "--orphan") for a in args):
            refs = refs[1:]                          # 新しいブランチ名の次が起点（無ければ HEAD のまま）
        refs = refs[:1]
    if sub == "reset":
        if not any(a in ("--hard", "--merge", "--keep") for a in args):
            return False
        refs = refs[:1] or ["HEAD"]
    if sub == "rebase" and not refs:
        refs = ["@{u}"]
    if not refs:
        return False
    base = ["git"] + (["--git-dir", gitdir] if gitdir else [])
    cwd = where if os.path.isdir(where) else None
    for r in refs:
        left = ALIAS_DEADLINE - time.monotonic()
        if left <= 0:
            return True
        pair = [r + "^", r] if sub in ("cherry-pick", "revert") else ["HEAD", r]
        try:
            res = subprocess.run(base + ["diff", "--quiet"] + pair + ["--"] + PROTECTED_PATHS,
                                 cwd=cwd, capture_output=True, timeout=min(5, left))
        except Exception:
            return True
        if res.returncode != 0:                      # 1 = 違いがある、それ以外 = 判断できない
            return True
    return False

def heredoc_words(line, arith=0):
    """行の中で本当に始まっているヒアドキュメントの終端語を返す（正規表現では判定しない）。
    shlex で字句に分けるので、引用符の中や # コメントの `<<WORD` はヒアドキュメント扱いしない。
    行だけでは字句に分けられない（引用符が次の行へ続くなど）ときは、ヒアドキュメント無しとみなす
    （本文を除かないだけなので、検査が漏れる側には倒れない）"""
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        toks = list(lex)
    except ValueError:
        return [], arith, False
    words = []
    # bash <<EOF や cat <<EOF | sh のように、本文をシェルが実行する。
    # $S <<EOF のように変数でコマンドを呼ぶ場合も、シェルかもしれないので本文を解析する
    runs = any(os.path.basename(t) in SHELLS for t in toks) or any(
        t.startswith("$") and (k == 0 or set(toks[k - 1]) <= set(";&|(")) for k, t in enumerate(toks))
    for k, t in enumerate(toks):
        # $(( … )) / (( … )) の中の << は算術の左シフトで、ヒアドキュメントではない
        arith += t.count("((") - t.count("))")
        if t == "<<" and k + 1 < len(toks) and arith <= 0:   # <<< はヒアストリングで別の字句になる
            w = toks[k + 1]
            dash = w.startswith("-")
            w = w[1:] if dash else w
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", w or ""):
                words.append((dash, w))
    return words, arith, runs

def strip_heredocs(text):
    """ヒアドキュメント（<<EOF … EOF）の本文を除く。本文はコマンドではないので、
    コミットメッセージ中の `cd …` や `git push` を文として解釈しないようにする"""
    out, pending, arith, runs = [], [], 0, False
    for line in text.split("\n"):
        if pending:
            dash, word = pending[0]
            if (line.lstrip("\t") if dash else line) == word:
                pending.pop(0)
                if runs and not pending:
                    out.append(")")
                continue
            if runs:
                out.append(line)   # シェルが実行する本文は、コマンドとして解析する
            continue
        out.append(line)
        # $(( … )) が複数行にまたがっても、中の << をヒアドキュメントと取り違えないよう、深さは行をまたいで数える
        pending, arith, runs = heredoc_words(line, arith)
        if pending and runs:
            out.append("(")        # 別のシェルで実行されるので、中の cd は外に効かない（サブシェル扱い）
    if pending:
        # 終端語が最後まで現れない（本当はヒアドキュメントではなかった疑い）: 除いた行も検査の保険に回す
        unterminated.append(text)
    return "\n".join(out)

found = {"commit": False, "push": False}
seen = []   # 検査対象にできなかった文の字句（ヒアドキュメント本文と # コメントは除く）
unterminated = []
cdhist = []
dirstack = []
handled = [False]
GITWORD = re.compile(r"\bgit\b")
KINDS = re.compile(r"\b(commit|push)\b")

def parse(text, start=None):
    # 改行は文の区切り。改行そのものも残す（# コメントは改行で終わるので、消すと後ろの行まで
    # コメント扱いになり、`# メモ` の次の行の cd / git commit を見落とす）
    # 行末の \ による行継続は、実際のシェルと同じく 1 行につなげてから、残りの改行を文の区切りにする
    body = re.sub(r"\\\n", "", strip_heredocs(text))
    lex = shlex.shlex(body.replace("\n", " ;\n"), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    tokens = list(lex)
    here, seg, stack, piped = (start or cwd), [], [], False
    for tok in tokens + [";"]:
        if tok and set(tok) <= set(";&|()"):
            if seg:
                n = len(out)
                handled[0] = False
                before = here
                here = segment(seg, here)
                # cmd & （バックグラウンド）とパイプラインの各部分はサブシェルで動くので、中の cd は後ろに効かない
                if piped or tok.rstrip(")") in ("&", "|", "|&"):
                    here = before
                # 検査対象にできた文（git commit / push）や、git の他のサブコマンド（git stash push など）の
                # 引数は、保険の判定に使わない
                if len(out) == n and not handled[0]:
                    seen.extend(seg)
            seg = []
            piped = tok.rstrip(")") in ("|", "|&")
            # ( … ) はサブシェル。中の cd は外に効かないので、閉じたら元の場所に戻す
            for ch in tok:
                if ch == "(":
                    stack.append(here)
                elif ch == ")" and stack:
                    here = stack.pop()
        else:
            seg.append(tok)

def segment(seg, here):
    # export GIT_DIR=... / declare -x ... / typeset -x ... / unset GIT_DIR は以降の文に効く
    # if / while / { などの予約語は読み飛ばす（{ cd x; } の cd は実際に効く）
    # command cd / builtin cd も cd として扱う（command -v は調べるだけ）
    while seg and seg[0] in ("{", "}", "!", "if", "then", "else", "elif", "fi", "while", "until", "do", "done", "time",
                             "command", "builtin"):
        if seg[0] == "command" and len(seg) > 1 and re.fullmatch(r"-p?[vV]p?", seg[1]):
            return here
        seg = seg[1:]
        while seg and seg[0] == "-p":
            seg = seg[1:]
    if not seg:
        return here
    # 同じコマンドの中で、commit より前にファイルを書き換えうる文があるか（フックは実行前に一度だけ
    # 動くので、後から書き込まれる内容は検査できない）。シェルの -c は中身を別に解析する
    # git の文は下でサブコマンドを見て判断する（コミットメッセージの "$(cat …)" を書き込みと取り違えない）
    # export -p > file のように、NON_WRITE の語でもリダイレクトやコマンド置換があれば書き込みうる
    if os.path.basename(seg[0]) != "git" and not check_readonly(seg) and (seg[0] not in NON_WRITE or writes_by_shell(seg)) \
            and not (os.path.basename(seg[0]) in SHELLS and "-c" in seg[1:-1]):
        wrote[0] = True
    if not check_readonly(seg):
        readonly_ok[0] = False
    # フックや検査設定に触れるか。引用符で分けた名前（.cla""ude）も字句に分けた後なら見える。
    # 変数（f=.claude; rm -rf $f）は展開してから、今いる場所（cd .claude; rm …）も見る
    joined = " ".join(seg)
    expanded = VAR.sub(lambda m: var_value(m), joined)
    if PROTECTED.search(joined) or PROTECTED.search(expanded) or PROTECTED.search(here + "/") \
            or any(may_name_protected(t) for t in seg):
        touches[0] = True
    if seg[0] in ("export", "declare", "typeset", "readonly", "local"):
        exported = seg[0] == "export" or any(a.startswith("-") and "x" in a for a in seg[1:])
        for a in seg[1:]:
            if ASSIGN.match(a):
                k, v = a.split("=", 1)
                assign(k, v, exported)
            elif exported and a in GIT_ENV_KEYS and a in maybe_env:   # export GIT_DIR（値は前の代入）
                shell_env[a] = maybe_env.pop(a)
        return here
    if seg[0] == "unset":
        for a in seg[1:]:
            shell_env.pop(a, None); maybe_env.pop(a, None)
            shell_vars[a] = None   # フック自身の環境に同じ名前があっても、unset 後は未定義として扱う
        return here
    env = dict(shell_env)
    # `env [-i] [-u NAME] K=V ... git ...` は env を読み飛ばす
    if seg[0] in ("env", "/usr/bin/env"):
        seg = seg[1:]
        while seg and seg[0].startswith("-"):
            if seg[0] in ("-u", "--unset") and len(seg) > 1:
                env.pop(seg[1], None); seg = seg[2:]
            else:
                seg = seg[1:]
    prefix = {}
    while seg and ASSIGN.match(seg[0]):   # 先頭の環境変数の代入
        k, v = seg[0].split("=", 1)
        prefix[k] = v
        seg = seg[1:]
    if not seg:
        # 代入だけの文（GIT_DIR=... ;）は以降の文に効く（export 済みの変数なら git にも渡る）
        for k, v in prefix.items():
            assign(k, v, False)
        return here
    env.update(prefix)
    if seg[0] == "popd":                                    # pushd で積んだ場所へ戻る
        if dirstack:
            return dirstack.pop()
        out.append("unresolved\tpopd")                     # 戻る先が分からない
        return here
    if seg[0] == "pushd":
        args = [a for a in seg[1:] if not a.startswith("-") or a == "-"]
        if not args:                                        # 引数なしの pushd は直前に積んだ場所と入れ替える
            if dirstack:
                top = dirstack.pop(); dirstack.append(here)
                return top
            out.append("unresolved\tpushd")
            return here
        if args[0].startswith(("+", "-")) and args[0][1:].isdigit():
            out.append("unresolved\t" + args[0])           # スタックの回転は追わない
            return here
        dirstack.append(here)
        return resolve(here, args[0], env)
    if seg[0] == "cd":
        args = [a for a in seg[1:] if a not in ("-L", "-P", "-e", "-@")]
        if not args:
            return resolve(here, "~", env)                  # 引数なしの cd はホームへ
        if args[0] == "-":
            prev = cdhist[-1] if cdhist else here           # cd - は直前の場所へ
            cdhist.append(here)
            return prev
        cdhist.append(here)
        return resolve(here, args[0], env)
    # 実行するコマンド自体が変数（$g $p、"$CMD" など）なら、分かる値に展開する。値が分からなければ、
    # git かどうか決められない（printf や base64 で組み立てた git push など）ので止める
    if seg[0].startswith("$") or "`" in seg[0]:
        v = VAR.sub(lambda m: (var_value(m) if (m.group(1) or m.group(2)) in shell_vars
                               else os.environ.get(m.group(1) or m.group(2), m.group(0))), seg[0])
        if "$" in v or "`" in v or not v:
            out.append("opaque\t実行するコマンドが変数（" + seg[0] + "）で、中身を決められません")
            return here
        seg = [v] + seg[1:]
    # eval は、引数が文字そのもの（変数・コマンド置換なし）なら中身を解析し、そうでなければ止める
    if seg[0] == "eval":
        body = " ".join(seg[1:])
        if "$" in body or "`" in body:
            out.append("opaque\teval の中身が実行時に決まり、検査先を決められません")
            return here
        parse(body, here)
        return here
    # bash -c "…" / sh -c "…" は、中のコマンドをその場所から解析する
    if os.path.basename(seg[0]) in SHELLS and "-c" in seg[1:-1]:
        parse(seg[seg.index("-c", 1) + 1], here)
        return here
    if os.path.basename(seg[0]) != "git":
        # git 以外の文の中の git commit / push（bash -c "git push"、$g push など）は、
        # 他の文で git を解析できていても見逃さないよう、この場所での commit / push として検査する
        text = " ".join(seg)
        if GITWORD.search(text) or seg[0].startswith("$"):
            for kind in dict.fromkeys(KINDS.findall(text)):
                if kind == "commit" and wrote[0]:
                    out.append("opaque\t同じコマンドの中で commit より前にファイルを書き換える文があり、書き換え後の内容を検査できません。書き換えと commit を別のコマンドに分けて実行してください")
                out.append("commit\t" + here + "\t-" if kind == "commit" else "push\t" + here + "\t-\t--branches\t-")
                found[kind] = True
        return here
    # git は先に -C で移動してから、--git-dir / --work-tree と GIT_DIR / GIT_WORK_TREE の
    # 相対パスをその場所から解釈する
    c, i, gd_opt, wt_opt, cfg = here, 1, None, None, {}
    while i < len(seg) and seg[i].startswith("-"):
        opt = seg[i]
        if opt in GIT_OPTS_WITH_ARG and i + 1 < len(seg):
            if opt == "-c" and "=" in seg[i + 1]:     # git -c key=value
                k, v = seg[i + 1].split("=", 1)
                cfg[k.lower()] = v
            if opt == "-C":
                c = resolve(c, seg[i + 1], env)
            elif opt == "--work-tree":
                wt_opt = seg[i + 1]
            elif opt == "--git-dir":
                gd_opt = seg[i + 1]
            i += 2
        else:
            if opt.startswith("--work-tree="):
                wt_opt = opt.split("=", 1)[1]
            elif opt.startswith("--git-dir="):
                gd_opt = opt.split("=", 1)[1]
            i += 1
    if wt_opt is None and "core.worktree" in cfg:    # git -c core.worktree=… も作業ツリーを変える
        wt_opt = cfg["core.worktree"]
    gd_opt_given, wt_opt_given = gd_opt is not None, wt_opt is not None
    if wt_opt is None and len(seg) > i and seg[i] in ("commit", "push"):
        # リポジトリの設定（.git/config）の core.worktree も作業ツリーを変える
        wt_cfg = git_config(c, resolve(c, gd_opt, env) if gd_opt else "", "core.worktree")
        if wt_cfg:
            wt_opt = wt_cfg
    if gd_opt is None:
        gd_opt = env.get("GIT_DIR")
    if wt_opt is None:
        wt_opt = env.get("GIT_WORK_TREE")
    gd = resolve(c, gd_opt, env) if gd_opt else ""
    d = resolve(c, wt_opt, env) if wt_opt else c
    handled[0] = True   # git の文として解析できた（git stash push などの語を保険の判定に回さない）
    if i >= len(seg):
        return here
    sub = seg[i]
    rest_args = seg[i + 1:]
    # サブコマンドを変数で渡している（git "$S"）: 分かる値なら展開し、分からなければ止める
    if "$" in sub or "`" in sub:
        sub = expand(sub)
        if "$" in sub or "`" in sub:
            out.append("opaque\tgit のサブコマンド（" + seg[i] + "）が変数で、中身を決められません")
            return here
    # エイリアス（git -c alias.ci=commit ci、git config alias.ci commit で登録したもの）を展開する。
    # ! で始まるシェルのエイリアスは中身を追えないので止める
    for _ in range(5):
        if sub in KNOWN_SUBS:
            break
        val = None
        for k, v in cfg.items():
            if k == "alias." + sub.lower():
                val = v
        if val is None:
            val = git_alias(c, gd, sub)
        if val is None:
            break
        if val.lstrip().startswith("!"):
            out.append("opaque\tgit のエイリアス「" + sub + "」はシェルのコマンドで、中身を追えません")
            return here
        try:
            words = shlex.split(val)
        except ValueError:
            words = []
        # エイリアスの値が git のグローバルオプションで始まる（alias.ci = -c x=y commit）なら読み飛ばす
        while words and words[0].startswith("-"):
            if words[0] == "-c" and len(words) > 1 and "=" in words[1]:
                k, v = words[1].split("=", 1)
                cfg[k.lower()] = v
                words = words[2:]
            elif words[0] in ("--no-pager", "-p", "--paginate", "-P"):
                words = words[1:]
            else:
                out.append("opaque\tgit のエイリアス「" + sub + "」の中身（" + words[0] + " で始まる）を追えません")
                return here
        if not words:
            break
        sub, rest_args = words[0], words[1:] + rest_args
    seg = seg[:i] + [sub] + rest_args
    # 展開後の文でも、読むだけか・保護対象に触れるかを判定し直す（git wipe → checkout -- .claude/… など）
    if not check_readonly(seg):
        readonly_ok[0] = False
    if PROTECTED.search(" ".join(seg)):
        touches[0] = True
    # checkout / stash pop などは作業ツリーを書き換える（init は .git を作るだけ、stash list / show は見るだけ）
    if sub not in GIT_READONLY and sub != "init" and not (sub == "stash" and rest_args[:1] in (["list"], ["show"])):
        wrote[0] = True
    # git show … > file や git add $(…) のように、リダイレクトやコマンド置換で書き込む場合も
    # （commit / push 自身のメッセージの "$(cat …)" は除く）
    if sub not in ("commit", "push") and writes_by_shell(seg):
        wrote[0] = True
    # パスを書かずに作業ツリー全体を書き換える操作は、フックや検査設定も書き換えうる
    if (sub == "clean" and not any(a in ("-n", "--dry-run") or (a.startswith("-") and not a.startswith("--") and "n" in a) for a in rest_args)) \
            or (sub == "reset" and any(a in ("--hard", "--merge", "--keep") for a in rest_args)) \
            or (sub == "stash" and rest_args[:1] in (["pop"], ["apply"])) \
            or (sub in ("checkout", "restore", "switch") and any(a in (".", ":/", "-f", "--force") for a in rest_args)):
        touches[0] = True
    # ブランチの切り替え・マージなどで、フックや検査設定の中身が変わるなら確認を求める
    if sub in ("checkout", "switch", "merge", "rebase", "cherry-pick", "revert", "pull", "am", "reset"):
        if protected_changes(d, gd, sub, rest_args):
            touches[0] = True
    if sub == "add":
        # git add -f / --force は .gitignore に一致するファイルも足す。フックの時点ではまだ実行前なので、
        # 検査用の一時インデックスにも同じファイルを -f で足す（.env を -f で取り込むのを見逃さない）
        args = seg[i + 1:]
        if any(a in ("-f", "--force") or (a.startswith("-") and not a.startswith("--") and "f" in a) for a in args):
            paths, opts_done = [], False
            for a in args:
                if a == "--":
                    opts_done = True
                elif opts_done or not a.startswith("-"):
                    paths.append(a)
            out.append("forceadd\t" + d + "\t" + (gd or "-") + "\t" + "\x1f".join(paths or ["."]))
        return here
    if sub not in ("commit", "push"):
        return here
    places = [(d, gd)]
    # export されたか分からない GIT_DIR / GIT_WORK_TREE の代入があれば、効いた場合の場所も検査する
    # （GIT_DIR と GIT_WORK_TREE は別々に判断する。片方をコマンドラインで指定していても、もう片方は曖昧なまま）
    gd_maybe = "GIT_DIR" in maybe_env and not gd_opt_given and "GIT_DIR" not in prefix
    wt_maybe = "GIT_WORK_TREE" in maybe_env and not wt_opt_given and "GIT_WORK_TREE" not in prefix
    if gd_maybe or wt_maybe:
        e2 = dict(env)
        if gd_maybe: e2["GIT_DIR"] = maybe_env["GIT_DIR"]
        if wt_maybe: e2["GIT_WORK_TREE"] = maybe_env["GIT_WORK_TREE"]
        g2 = gd if gd_opt_given else (resolve(c, e2["GIT_DIR"], e2) if e2.get("GIT_DIR") else "")
        d2 = d if wt_opt_given else (resolve(c, e2["GIT_WORK_TREE"], e2) if e2.get("GIT_WORK_TREE") else c)
        if (d2, g2) != (d, gd):
            places.append((d2, g2))
    if sub == "commit" and wrote[0]:
        out.append("opaque\t同じコマンドの中で commit より前にファイルを書き換える文があり、書き換え後の内容を検査できません。書き換えと commit を別のコマンドに分けて実行してください")
        return here
    for pd, pg in places:
        if sub == "commit":
            out.append("commit\t" + pd + "\t" + (pg or "-"))
        else:
            refs, remote = push_sources(seg[i + 1:])
            # 送る ref の指定が無く push.default=matching なら、同名のブランチを全部送る
            if refs == ["HEAD"] and git_config(pd, pg, "push.default") == "matching":
                refs = ["--branches"]
            out.append("push\t" + pd + "\t" + (pg or "-") + "\t" + (" ".join(refs) or "-") + "\t" + (remote or "-"))
    found[sub] = True
    return here

try:
    parse(cmd)
    rest = " ".join(seen + unterminated)
except ValueError:
    rest = cmd   # 字句に分けられない: 生のコマンド全体で判断する
    readonly_ok[0] = False   # 読むだけとも分からない
# コマンド置換（$( … ) / `…`）の中の git commit / push は、どこで何を対象に実行されるかを
# 決められない（無引用のヒアドキュメント本文の中の置換も、実際に実行される）ので止める
SUBST = re.compile(r"\$\([^()]*\bgit\b[^()]*\b(?:commit|push)\b[^()]*\)|`[^`]*\bgit\b[^`]*\b(?:commit|push)\b[^`]*`")
# 引用付きのヒアドキュメント（<<\x27EOF\x27 / <<"EOF" / <<\\EOF）の本文は $( … ) が展開されないので見ない
# （git commit -m "$(cat <<\x27EOF\x27 … git push の説明 … EOF)" のようなコミットメッセージで止めない）
def strip_quoted_heredocs(text):
    res, word = [], None
    for line in text.split("\n"):
        if word is not None:
            if line.strip("\t") == word:
                word = None
            continue
        res.append(line)
        # <<\x27EOF\x27 / <<"EOF" / <<\\EOF はどれも本文を展開しない
        m = re.search(r"<<-?\s*(?:([\x27\"])([A-Za-z_][A-Za-z0-9_]*)\1|\\([A-Za-z_][A-Za-z0-9_]*))", line)
        if m:
            word = m.group(2) or m.group(3)
    return "\n".join(res)
if SUBST.search(strip_quoted_heredocs(cmd)):
    out.append("subst\t-")
# 解析で拾えなかったが commit / push らしき記述はある（解析の失敗、変数経由の git など）:
# 安全側に倒して、拾えなかった種類ごとに作業ディレクトリでの commit / push として検査する
# （どのブランチを push するか分からないので、push はまだ送っていない全ブランチのコミットを見る）
# （commit を解析できていても、push を拾えていなければ push も検査する）
# ヒアドキュメント本文と # コメントの中の文字は見ない（コミットメッセージ中の「git push」で誤って止めない）
if GITWORD.search(rest):
    if not found["commit"] and re.search(r"\bcommit\b", rest):
        if wrote[0]:
            out.append("opaque\t同じコマンドの中で commit より前にファイルを書き換える文があり、書き換え後の内容を検査できません。書き換えと commit を別のコマンドに分けて実行してください")
        out.append("commit\t" + cwd + "\t-")
    if not found["push"] and re.search(r"\bpush\b", rest):
        out.append("push\t" + cwd + "\t-\t--branches\t-")
# $\x27\\x2e…\x27（ANSI-C 引用）は shlex では名前を復元できないので、触れているものとして扱う
if (touches[0] or PROTECTED.search(cmd) or "$\x27" in cmd) and not readonly_ok[0]:
    out.append("ask\t-")

# ---- commit / push を含むコマンドは「単純な形」に限る ----
# シェルの書き方をすべて追うことはできないので、commit / push を含むコマンドは、検査先を確実に決められる
# 形（cd、git add / commit / push などを && か ; か改行でつなぐだけ）でなければ止める。
# 変数・コマンド置換・パイプ・バックグラウンド・サブシェル・リダイレクト・別のシェル・git -c などを使う
# commit / push は、分けて単純な形で実行し直してもらう（コミットメッセージの "$(cat <<\x27EOF\x27 … EOF)" と
# -F - <<\x27EOF\x27 は、本文が展開されないので使ってよい）
STRICT_GIT_SUBS = {"add", "commit", "push", "status", "diff", "log", "show", "fetch", "rev-parse", "ls-files",
                   "branch", "remote", "init"}
STRICT_CMDS = {"cd", "pwd", "echo", "printf", "true", "ls", "sleep"}
MSG_SUBST = re.compile(r"((?:^|\s)(?:-m|--message)(?:=|\s+)\")\$\(\s*cat\s+<<-?\s*([\x27\"])([A-Za-z_][A-Za-z0-9_]*)\2[ \t]*\n.*?\n[ \t]*\3[ \t]*\n\s*\)", re.S)
MSG_HEREDOC = re.compile(r"((?:^|\s)(?:-F|--file)(?:=|\s+)-\s*)<<-?\s*(?:([\x27\"])([A-Za-z_][A-Za-z0-9_]*)\2|\\([A-Za-z_][A-Za-z0-9_]*))[ \t]*\n.*?\n[ \t]*(?:\3|\4)[ \t]*(?=\n|$)", re.S)

MSG_START = re.compile(r"((?:^|\s)(?:-m|--message)(?:=|\s+)\")\$\(\s*cat\s+<<(-?)\s*([\x27\"])([A-Za-z_][A-Za-z0-9_]*)\3[ \t]*\n")

def strip_msg_subst(text):
    """-m "$(cat <<\x27EOF\x27 … EOF
)" を MSG に置き換える。実際のシェルと同じく、最初に現れた終端語の行で
    本文が終わるものとし、その直後が空白と ) だけのときに限る（それ以外は置き換えず、単純な形ではないとして止める）"""
    out, pos = [], 0
    while True:
        m = MSG_START.search(text, pos)
        if not m:
            out.append(text[pos:])
            return "".join(out)
        dash, word = m.group(2) == "-", m.group(4)
        i, end = m.end(), None
        while i <= len(text):
            j = text.find("\n", i)
            line = text[i:] if j < 0 else text[i:j]
            if (line.lstrip("\t") if dash else line) == word:
                rest = text[(len(text) if j < 0 else j + 1):]
                k = len(rest) - len(rest.lstrip())
                if rest[k:k + 1] == ")":
                    end = (len(text) if j < 0 else j + 1) + k + 1
                break
            if j < 0:
                break
            i = j + 1
        if end is None:
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        out.append(text[pos:m.start()] + m.group(1) + "MSG")
        pos = end

def strict_problem(text):
    # コミットメッセージの位置（-m "$(cat <<\x27EOF\x27 …)" と -F - <<\x27EOF\x27）のものだけを、本文ごと除く
    t = strip_msg_subst(text)
    t = MSG_HEREDOC.sub(lambda m: m.group(1), t)
    # 一重引用符の外の $ と ` は、変数やコマンド置換（中身を決められない）
    # バックスラッシュのエスケープも POSIX シェルと同じく扱う（引用符の外は次の 1 文字、二重引用符の中は
    # $ ` " \ 改行の前だけがエスケープ、一重引用符の中はエスケープ無し）。\" で引用符の状態を取り違えない
    q, skip, esc = None, False, False
    for k, ch in enumerate(t):
        if skip:                                  # # コメントは行末まで見ない
            skip = ch != "\n"
            continue
        if esc:
            esc = False
            continue
        if q == "\x27":
            if ch == "\x27":
                q = None
            continue
        if q == "\"":
            if ch == "\\" and t[k + 1:k + 2] in ("$", "`", "\"", "\\", "\n"):
                esc = True
            elif ch == "\"":
                q = None
            elif ch in "$`":
                return "引用符の中の変数・コマンド置換"
            continue
        if ch == "\\":
            esc = True
        elif ch == "#" and (k == 0 or t[k - 1] in " \t\n;&|"):
            skip = True
        elif ch in "\x27\"":
            q = ch
        elif ch in "$`":
            return "変数・コマンド置換"
    if "<<" in t:
        return "ヒアドキュメント（コミットメッセージ以外）"
    lex = shlex.shlex(re.sub(r"\\\n", "", t).replace("\n", " ;\n"), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        toks = list(lex)
    except ValueError:
        return "字句に分けられない書き方"
    segs, seg = [], []
    for tok in toks + [";"]:
        if tok and set(tok) <= set(";&|()<>"):
            if tok in (";", "&&", ";;") or set(tok) <= {";"}:
                if seg:
                    segs.append(seg)
                seg = []
                continue
            if tok in (">", ">&", "2>&1") or tok.startswith(">"):
                seg.append(tok)
                continue
            return "パイプ・バックグラウンド・サブシェル・|| などの区切り（" + tok + "）"
        seg.append(tok)
    for sg in segs:
        for k, a in enumerate(sg):
            if a.startswith(">") or a == ">&":
                nxt = sg[k + 1] if k + 1 < len(sg) else ""
                if not (nxt == "/dev/null" or (a == ">&" and nxt.isdigit())):
                    return "リダイレクトによる書き込み"
        words = [a for k, a in enumerate(sg)
                 if not (a.startswith(">") or (k and sg[k - 1].startswith(">"))
                         or (a.isdigit() and k + 1 < len(sg) and sg[k + 1].startswith(">")))]
        if not words:
            continue
        if ASSIGN.match(words[0]):
            return "環境変数の代入（" + words[0].split("=", 1)[0] + "）"
        c0 = words[0]
        if c0 in STRICT_CMDS:
            continue
        if c0 != "git":
            return "git 以外のコマンド（" + c0 + "）"
        i = 1
        while i < len(words) and words[i].startswith("-"):
            if words[i] == "-C" and i + 1 < len(words):
                i += 2
            elif words[i] == "--no-pager":
                i += 1
            else:
                return "git のオプション（" + words[i] + "）"
        if i >= len(words) or words[i] not in STRICT_GIT_SUBS:
            return "git のサブコマンド（" + (words[i] if i < len(words) else "なし") + "）"
        for a in words[i + 1:]:
            if a.startswith(("--exec", "--receive-pack", "--upload-pack", "--output", "--ext-diff", "--template")):
                return "git のオプション（" + a + "）"
    return None

if any(o.split("\t", 1)[0] in ("commit", "push") for o in out):
    why = strict_problem(cmd)
    if why:
        out.append("opaque\tcommit / push を含むコマンドに、検査先を確実に決められない書き方（" + why + "）があります。"
                   "cd と git add / git commit / git push などを && でつなぐだけの単純な形にして、"
                   "ほかの処理は別のコマンドに分けて実行してください")
# 決められないパスは、commit / push があるときだけ問題にする（git status などは止めない）
if not any(o.split("\t", 1)[0] in ("commit", "push", "subst", "opaque") for o in out):
    out = [o for o in out if not o.startswith("unresolved\t")]
print("\n".join(dict.fromkeys(out)))
') || block "コマンドを解析できなかったため、念のため止めました。"
[ -z "$targets" ] && allow

# PATH にある gitleaks は使わない（同じ版を名乗る別物を検証できないため）。SHA-256 を確かめて
# キャッシュした公式バイナリだけを使う
find_gitleaks() {
  local os arch key cache bin tgz
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) return 1 ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=x64 ;; aarch64|arm64) arch=arm64 ;; *) return 1 ;; esac
  key="${os}_${arch}"
  cache="${XDG_CACHE_HOME:-$HOME/.cache}/secret-guard/gitleaks-${GITLEAKS_VERSION}-${key}"
  bin="$cache/gitleaks"
  if [ ! -x "$bin" ]; then
    mkdir -p "$cache" || return 1
    # 同時に複数のフックが取得しても壊れないよう、プロセスごとの一時ディレクトリに取得・展開してから置き換える
    local dl
    dl=$(mktemp -d "$cache/dl.XXXXXX") || return 1
    tgz="$dl/gitleaks.tar.gz"
    local left=$((DEADLINE - SECONDS - 10))
    [ "$left" -gt 60 ] && left=60
    [ "$left" -gt 0 ] || return 1
    curl -fsSL --connect-timeout 15 --max-time "$left" -o "$tgz" \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${key}.tar.gz" || { rm -rf "$dl"; return 1; }
    if command -v sha256sum >/dev/null 2>&1; then
      echo "$(gitleaks_sha256 "$key")  $tgz" | sha256sum -c - >/dev/null || { rm -rf "$dl"; return 1; }
    else
      echo "$(gitleaks_sha256 "$key")  $tgz" | shasum -a 256 -c - >/dev/null || { rm -rf "$dl"; return 1; }
    fi
    tar -xzf "$tgz" -C "$dl" gitleaks && mv -f "$dl/gitleaks" "$bin" || { rm -rf "$dl"; return 1; }
    rm -rf "$dl"
  fi
  echo "$bin"
}

GL=""
# 除外設定（.gitleaks.toml / .gitleaksignore）は、検査する場所のリポジトリのルートから読む
# （gitleaks は検査対象のディレクトリしか探さないので、サブディレクトリで commit すると読まれない）
gl_cfg() {
  GLCFG=()
  local root
  root=$(cd "$1" 2>/dev/null && git rev-parse --show-toplevel 2>/dev/null) || root=$1
  [ -n "$root" ] || root=$1
  [ -f "$root/.gitleaks.toml" ] && GLCFG+=(--config "$root/.gitleaks.toml")
  [ -f "$root/.gitleaksignore" ] && GLCFG+=(--gitleaks-ignore-path "$root/.gitleaksignore")
  return 0
}
tmp_out=$(mktemp "${TMPDIR:-/tmp}/secret-guard-out.XXXXXX") || block "一時ファイルを作れませんでした。"

# 期限までの残り秒数で "$@" を実行する（macOS には timeout コマンドが無いので自前で見張る）。
# 期限を過ぎて打ち切ったら 124 を返す
deadline_run() {
  local left=$((DEADLINE - SECONDS)) pid w rc
  [ "$left" -gt 0 ] || return 124
  # 標準入力を渡すときは DR_IN にファイルを指定する（& で起動すると標準入力は /dev/null になるため）
  if [ -n "${DR_IN:-}" ]; then "$@" <"$DR_IN" & else "$@" & fi
  pid=$!
  # 見張りの出力は捨てる（$( … ) の中で呼ぶので、開いたままだと sleep の終わりまで待たされる）
  # 先に終わったら見張りを止める。見張りの中の sleep も一緒に止める（残すと最大 100 秒残る）
  ( sleep "$left" & s=$!
    trap 'kill "$s" 2>/dev/null; exit 0' TERM
    wait "$s"
    kill -TERM "$pid" 2>/dev/null; sleep 2; kill -KILL "$pid" 2>/dev/null ) >/dev/null 2>&1 &
  w=$!
  wait "$pid"; rc=$?
  kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
  [ "$((DEADLINE - SECONDS))" -le 0 ] && [ "$rc" -ne 0 ] && [ "$rc" -ne "$LEAK_EXIT" ] && return 124
  return "$rc"
}

too_slow() {
  block "シークレット検査がフックの制限時間内に終わらなかったため、念のため止めました（${1}）。push するコミットを分ける、または手元で gitleaks を実行して確認してください。"
}

# gitleaks を $dir で実行する。検出ありなら理由付きで止め、gitleaks 自体の失敗も止める（別の文言で）
run() {
  local dir=$1; shift
  local out rc
  # 出力は $( … ) ではなくファイルで受ける（打ち切った gitleaks の子プロセスが出力を開いたままだと、
  # $( … ) はそれが終わるまで戻らず、期限が効かなくなる）
  gl_cfg "$dir"
  (cd "$dir" && deadline_run "$GL" git "${GLCFG[@]+"${GLCFG[@]}"}" --redact --verbose --no-banner --no-color --exit-code "$LEAK_EXIT" "$@" .) >"$tmp_out" 2>&1
  rc=$?
  out=$(cat "$tmp_out")
  [ "$rc" -eq 124 ] && too_slow "$dir"
  case "$rc" in
    0) ;;
    "$LEAK_EXIT")
      block "シークレットらしき値を検出したため止めました（${dir}）。値を取り除いてから実行し直してください（誤検知なら .gitleaks.toml に理由付きで除外を追加）。
$(printf '%s\n' "$out" | grep -E '^(RuleID|File|Line|Commit|Finding):|leaks found' | head -40)" ;;
    *)
      block "gitleaks の実行に失敗したため、念のため止めました（${dir}、終了コード ${rc}）。
$(printf '%s\n' "$out" | tail -20)" ;;
  esac
}

scan_dir() {
  local dir=$1 out rc
  gl_cfg "$dir"
  deadline_run "$GL" dir "${GLCFG[@]+"${GLCFG[@]}"}" --redact --verbose --no-banner --no-color --exit-code "$LEAK_EXIT" "$dir" >"$tmp_out" 2>&1
  rc=$?
  out=$(cat "$tmp_out")
  [ "$rc" -eq 124 ] && too_slow "$dir"
  case "$rc" in
    0) ;;
    "$LEAK_EXIT")
      block "シークレットらしき値を検出したため止めました（${dir}）。値を取り除いてから実行し直してください（誤検知なら .gitleaks.toml に理由付きで除外を追加）。
$(printf '%s\n' "$out" | grep -E '^(RuleID|File|Line|Finding):|leaks found' | head -40)" ;;
    *)
      block "gitleaks の実行に失敗したため、念のため止めました（${dir}、終了コード ${rc}）。
$(printf '%s\n' "$out" | tail -20)" ;;
  esac
}

scan_commit() {
  local dir=$1 real
  # まず、いまステージされている内容（実インデックス）をそのまま検査する（ステージ後に作業ツリーから
  # 消しても、コミットされるのはステージした内容）
  run "$dir" --pre-commit --staged
  # 次に、未追跡のファイルも含めて「全部 add した状態」を一時インデックスに作り、それをステージ済みとして検査する
  real=$(cd "$dir" && git rev-parse --path-format=absolute --git-path index) || block "インデックスの場所を取得できませんでした（${dir}）。"
  tmp_index=$(mktemp "${TMPDIR:-/tmp}/secret-guard-index.XXXXXX") || block "一時ファイルを作れませんでした。"
  if [ -f "$real" ]; then cp "$real" "$tmp_index" || block "インデックスを複製できませんでした（${dir}）。"; else rm -f "$tmp_index"; fi
  (cd "$dir" && GIT_INDEX_FILE="$tmp_index" git add -A) >/dev/null 2>&1 || block "検査用のインデックスを作れませんでした（${dir}）。"
  # 同じコマンドの git add -f で足されるファイル（.gitignore に一致するものも）を一時インデックスに足す
  local k d g p
  while IFS="$(printf '\t')" read -r k d g p; do
    [ "$k" = forceadd ] && [ "$d" = "$dir" ] || continue
    local fp=()
    IFS="$(printf '\037')" read -r -a fp <<<"$p"
    (cd "$dir" && GIT_INDEX_FILE="$tmp_index" git add -f -- "${fp[@]}") >/dev/null 2>&1 \
      || block "git add -f で足すファイル（${fp[*]}）を検査用のインデックスに載せられなかったため、念のため止めました（${dir}）。"
  done <<FA
$targets
FA
  GIT_INDEX_FILE="$tmp_index" run "$dir" --pre-commit --staged
  rm -f "$tmp_index"; tmp_index=""
}

scan_push() {
  local dir=$1 refs=$2 remote=$3 r ok="" not
  [ -n "$refs" ] || return 0   # ブランチの削除など、転送するコミットが無い
  # ref が解決できない（push 先で作る名前など）ものは除き、何も残らなければ HEAD を見る
  for r in $refs; do
    case "$r" in
      --*) ok="$ok $r" ;;
      *) (cd "$dir" && git rev-parse --verify -q "$r^{commit}") >/dev/null 2>&1 && ok="$ok $r" ;;
    esac
  done
  if [ -z "$ok" ]; then
    # push 先の ref の指定が無いとき、push.default=matching なら同名のブランチを全部 push する
    if [ "$(cd "$dir" && git config --get push.default 2>/dev/null)" = matching ]; then ok=" --branches"; else ok=" HEAD"; fi
  fi
  # push 先が設定済みのリモート名なら、そのリモートにまだ無いコミットだけを見る。
  # 指定が無ければ、上流（なければ origin）。URL など特定できない宛先なら、push する全コミットを見る。
  if [ -z "$remote" ]; then
    remote=$(cd "$dir" && git rev-parse --abbrev-ref --symbolic-full-name '@{push}' 2>/dev/null | cut -d/ -f1)
    [ -n "$remote" ] || remote=origin
  fi
  if (cd "$dir" && git remote) 2>/dev/null | grep -Fxq -- "$remote"; then
    not="--not --remotes=$remote"
  else
    not=""
  fi
  # 「push する新規コミットが無い」と「rev-list 自体の失敗」を取り違えないよう、終了コードを見る
  local pending rc
  # shellcheck disable=SC2086
  pending=$(cd "$dir" && git rev-list $ok $not -n 1 2>&1)
  rc=$?
  [ "$rc" -eq 0 ] || block "push するコミットを特定できなかったため、念のため止めました（${dir}、git rev-list の終了コード ${rc}）。
$(printf '%s\n' "$pending" | tail -5)"
  if [ -n "$pending" ]; then
    # 末尾に空白が残ると gitleaks は 0 バイトしか検査せず「検出なし」になるので、空白を付けない
    local lo="${ok# }"
    [ -n "$not" ] && lo="$lo $not"
    run "$dir" --log-opts="$lo"
  fi
}

while IFS="$(printf '\t')" read -r kind dir gitdir refs remote; do
  [ -z "$kind" ] && continue
  # 空の欄は "-"（タブ区切りの空欄は read で詰められてしまうため）
  [ "$gitdir" = "-" ] && gitdir=""
  [ "$remote" = "-" ] && remote=""
  [ "$refs" = "-" ] && refs=""
  if [ "$kind" = subst ]; then
    block "コマンド置換（\$( … ) や \`…\`）の中に git commit / push があり、検査先を決められないため止めました。置換の外に出して実行し直してください。"
  fi
  [ "$kind" = forceadd ] && continue   # commit の検査のときに使う
  if [ "$kind" = ask ]; then ASK=1; continue; fi
  [ "$kind" = opaque ] && block "${dir}（念のため止めました）。"
  if [ "$kind" = unresolved ]; then
    block "コマンド中のパス（${dir}）が変数を含んでいて、どこを commit / push するのか決められないため止めました。パスを直接書いて実行し直してください。"
  fi
  # --git-dir / GIT_DIR の指定があれば、以降の git（gitleaks の中の git も）をそのリポジトリに向ける
  if [ -n "$gitdir" ]; then export GIT_DIR="$gitdir" GIT_WORK_TREE="$dir"; else unset GIT_DIR GIT_WORK_TREE; fi
  [ -n "$GL" ] || GL=$(find_gitleaks) || block "gitleaks を用意できなかったため、念のため止めました（シークレット検査ができない状態です）。"
  # まだ git リポジトリでない場所（同じコマンドの中で git init する場合など）は、push するものは無いが、
  # commit なら最初のコミットに入るファイルを、ディレクトリごと検査する
  if ! (cd "$dir" 2>/dev/null && git rev-parse --git-dir) >/dev/null 2>&1; then
    # push するのにリポジトリでない（存在しない場所への cd など）: 実際の bash では cd が失敗して
    # 別の場所で push されうるので、検査を飛ばさず止める
    [ "$kind" = commit ] || block "push する場所（${dir}）が git リポジトリと確認できないため止めました。リポジトリのディレクトリで実行し直してください。"
    [ -d "$dir" ] || block "commit する場所（${dir}）がまだ無く、検査できないため止めました。ディレクトリを作るコマンドと commit するコマンドを分けて実行してください。"
    scan_dir "$dir"
    continue
  fi
  case "$kind" in
    commit) scan_commit "$dir" ;;
    push)   scan_push "$dir" "$refs" "$remote" ;;
  esac
done <<EOF
$targets
EOF

# commit するなら、コマンドの文字列そのもの（-m のコミットメッセージ、ヒアドキュメントの本文など）も検査する。
# ファイルの検査ではコミットメッセージは見えないため
if printf '%s\n' "$targets" | grep -q '^commit'; then
  [ -n "$GL" ] || GL=$(find_gitleaks) || block "gitleaks を用意できなかったため、念のため止めました（シークレット検査ができない状態です）。"
  tmp_cmd=$(mktemp "${TMPDIR:-/tmp}/secret-guard-cmd.XXXXXX") || block "一時ファイルを作れませんでした。"
  printf '%s' "$input" | python3 -c 'import json,sys; sys.stdout.write((json.load(sys.stdin).get("tool_input") or {}).get("command") or "")' >"$tmp_cmd" \
    || block "コマンドを取り出せなかったため、念のため止めました。"
  # 除外設定は、commit する場所ごとのものを使う（ファイルの検査と合わせる）
  unset GIT_DIR GIT_WORK_TREE   # 上のループで最後の対象に向けたままにしない
  printf '%s\n' "$targets" | awk -F '\t' '$1 == "commit" { print $2 }' | sort -u >"$tmp_out.dirs"
  while IFS= read -r cdir; do
    gl_cfg "$cdir"
    DR_IN="$tmp_cmd" deadline_run "$GL" stdin "${GLCFG[@]+"${GLCFG[@]}"}" --redact --verbose --no-banner --no-color --exit-code "$LEAK_EXIT" >"$tmp_out" 2>&1
    rc=$?
    [ "$rc" -eq 124 ] && too_slow "コマンドの文字列"
    case "$rc" in
      0) ;;
      "$LEAK_EXIT")
        block "コマンドの文字列（コミットメッセージなど）にシークレットらしき値があるため止めました。値を取り除いてから実行し直してください。
$(grep -E '^(RuleID|Line|Finding):|leaks found' "$tmp_out" | head -20)" ;;
      *)
        block "gitleaks の実行に失敗したため、念のため止めました（コマンドの文字列、終了コード ${rc}）。
$(tail -20 "$tmp_out")" ;;
    esac
  done <"$tmp_out.dirs"
  rm -f "$tmp_out.dirs"
fi
allow
