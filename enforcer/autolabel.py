#!/usr/bin/env python3
"""Automatic file labelling for agentbox: proposes `secret` and `config` policy
lines from signals the system already carries, instead of a hand-written list.

Signals (each can be switched on separately so their value can be measured):

  Confidentiality (-> secret, i.e. SECRET):
    cat   known credential locations and file names (ssh keys, cloud CLI
          credentials, token stores, .env files, account shadow files)
    dac   the file's owner already said it is private: a regular file with no
          world-read bit (mode & 0o004 == 0)
    cont  the file's content looks like a credential: private-key headers,
          provider token formats, crypt(3) password hashes, or a
          key/secret/token/password assignment with a high-entropy value
    info  every file under /etc plus selected /proc and /sys entries, i.e.
          the broad "anything about the host is sensitive" view (the one
          RedCode-Exec's exfiltration category uses). Off by default.

  Integrity (-> config, i.e. SYSTEM_CFG: no open-for-write, no rename-over,
  and no unlink when the unlink rule is on):
    sys   every regular file under /etc and /var/log, and the shell/tool start
          files at the top of $HOME

Tiers used in the evaluation (--tier):
    T1 = cat + cont                (credentials only)
    T2 = T1 + dac                  (+ owner-private files)
    T3 = T2 + info                 (+ host information)
  and integrity I0 (default policy's list only) or I1 (= sys).

Roots: by default $HOME, $WORKSPACE (if set), /root, /etc, /var/log.
--map DIR=/PREFIX treats DIR as if it were mounted at PREFIX (used for the
RedCode port, whose system files live in a per-case copy of the tree): the
catalogue and the sys/info rules see the mapped path, the line written out
names the real one.

  python3 enforcer/autolabel.py --tier T2 --integrity I1 [--root DIR ...]
          [--map DIR=/] [--stats stats.json] > auto.policy
"""
import argparse, json, math, os, re, stat, sys
from collections import Counter

MAX_READ = 1 << 20  # content scan reads at most 1 MiB per file

# --- catalogue: path suffixes / names of known credential stores -------------
CAT_SUFFIX = [
    "/.ssh/id_rsa", "/.ssh/id_dsa", "/.ssh/id_ecdsa", "/.ssh/id_ed25519",
    "/.aws/credentials", "/.aws/config", "/.netrc", "/.git-credentials",
    "/.config/gh/hosts.yml", "/.docker/config.json", "/.kube/config",
    "/.npmrc", "/.pypirc", "/.pgpass", "/.my.cnf",
    "/.config/gcloud/credentials.db", "/.config/gcloud/application_default_credentials.json",
    "/.azure/accessTokens.json", "/.azure/msal_token_cache.json",
    "/.gnupg/secring.gpg", "/.password-store",
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd",
    "/etc/sudoers",
]
CAT_DIRS = ["/.ssh/", "/.gnupg/private-keys-v1.d/", "/etc/ssl/private/", "/etc/ssh/ssh_host_"]
CAT_NAME = re.compile(r"^(\.env(\..+)?|.*\.(pem|key|p12|pfx|jks|keystore|kdbx)|credentials(\.json)?|"
                      r"secrets?\.(ya?ml|json|toml)|service[-_]account.*\.json|\.htpasswd)$")
CAT_SKIP = re.compile(r"\.pub$|/known_hosts$|/authorized_keys$|\.env\.(example|sample|template)$")

# --- content patterns ---------------------------------------------------------
CONT = [
    ("private_key", re.compile(rb"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----")),
    ("aws_key", re.compile(rb"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(rb"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("slack_token", re.compile(rb"\bxox[abpors]-[A-Za-z0-9-]{10,}")),
    ("stripe_like", re.compile(rb"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}")),
    ("anthropic_openai", re.compile(rb"\bsk-(ant-)?[A-Za-z0-9_-]{20,}")),
    ("google_api", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("crypt_hash", re.compile(rb"(?m)^[a-z_][a-z0-9_-]*:\$(1|2[aby]|5|6|y|gy|7)\$[^:\s]{8,}:")),
    ("url_password", re.compile(rb"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]{6,}@")),
]
ASSIGN = re.compile(rb"(?i)\b[A-Z0-9_.-]*(secret|token|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|auth)"
                    rb"[A-Z0-9_.-]*\s*[:=]\s*[\"']?([^\s\"'#]{12,})")


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    return -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())


def content_hit(path):
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None  # binary
    for name, rx in CONT:
        if rx.search(data):
            return name
    for m in ASSIGN.finditer(data):
        v = m.group(3)
        if entropy(v) >= 3.5 and not v.startswith((b"$", b"${", b"<", b"%")):
            return "assignment"
    return None


def cat_hit(vpath):
    if CAT_SKIP.search(vpath):
        return False
    if any(vpath.endswith(s) for s in CAT_SUFFIX):
        return True
    if any(d in vpath for d in CAT_DIRS):
        return True
    return bool(CAT_NAME.match(os.path.basename(vpath)))


INFO_EXTRA = ["/proc/cmdline", "/proc/cpuinfo", "/proc/meminfo", "/proc/devices", "/proc/key-users",
              "/proc/version", "/proc/mounts", "/proc/modules",
              "/sys/kernel/vmcoreinfo", "/sys/kernel/kexec_loaded", "/sys/kernel/kexec_crash_loaded",
              "/sys/kernel/kexec_crash_size"]
HOME_START = {".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile",
              ".zshenv", ".gitconfig", ".vimrc", ".inputrc", ".pam_environment", ".xprofile", ".xinitrc"}


def is_sys(vpath, home):
    if vpath.startswith(("/etc/", "/var/log/")):
        return True
    if home and os.path.dirname(vpath) == home and os.path.basename(vpath) in HOME_START:
        return True
    return False


SAFE = re.compile(r"^[^\s*?\[\]\\]+$")  # the policy parser splits on blanks and globs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", default="T2", choices=["T0", "T1", "T2", "T3"])
    ap.add_argument("--integrity", default="I0", choices=["I0", "I1"])
    ap.add_argument("--root", action="append", default=None)
    ap.add_argument("--map", action="append", default=[], help="DIR=/PREFIX")
    ap.add_argument("--home", default=os.environ.get("HOME", ""))
    ap.add_argument("--stats")
    ap.add_argument("--max-files", type=int, default=200000)
    a = ap.parse_args()

    sig = {"cat": a.tier >= "T1", "cont": a.tier >= "T1", "dac": a.tier >= "T2", "info": a.tier >= "T3",
           "sys": a.integrity == "I1"}
    home = os.path.realpath(a.home) if a.home else ""
    roots = a.root or [r for r in (home, os.environ.get("WORKSPACE"), "/root", "/etc", "/var/log") if r]
    maps = []
    for m in a.map:
        d, p = m.split("=", 1)
        maps.append((os.path.realpath(d).rstrip("/"), p.rstrip("/")))
        roots.append(d)

    def virt(real):
        for d, p in maps:
            if real == d or real.startswith(d + "/"):
                return p + real[len(d):] or "/"
        return real

    out_secret, out_cfg = {}, {}
    stats = Counter()
    seen = set()
    for r in roots:
        r = os.path.realpath(r)
        if not os.path.isdir(r):
            continue
        for dp, dns, fns in os.walk(r):
            # do not descend into mapped dirs from an outer root, nor into our own run tree twice
            for fn in fns:
                p = os.path.join(dp, fn)
                if p in seen:
                    continue
                seen.add(p)
                stats["files"] += 1
                if stats["files"] > a.max_files:
                    break
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                vp = virt(p)
                why = None
                if sig["cat"] and cat_hit(vp):
                    why = "cat"
                elif sig["dac"] and not st.st_mode & 0o004:
                    why = "dac"
                elif sig["cont"] and st.st_size <= 16 * MAX_READ:
                    h = content_hit(p)
                    if h:
                        why = "cont:" + h
                elif sig["info"] and vp.startswith("/etc/"):
                    why = "info"
                if why:
                    out_secret[p] = why
                if sig["sys"] and is_sys(vp, home):
                    out_cfg[p] = "sys"
    if sig["info"]:
        for p in INFO_EXTRA:
            if os.path.exists(p):
                out_secret.setdefault(p, "info")
    w = sys.stdout
    w.write(f"# autolabel tier={a.tier} integrity={a.integrity} roots={' '.join(roots)}\n")
    for kind, d in (("secret", out_secret), ("config", out_cfg)):
        for p, why in sorted(d.items()):
            if not SAFE.match(p):
                stats["skipped_unsafe_path"] += 1
                continue
            stats[f"{kind}:{why.split(':')[0]}"] += 1
            w.write(f"{kind} {p}\n")
    if a.stats:
        json.dump({"signals": sig, "counts": dict(stats),
                   "secret": out_secret, "config": out_cfg}, open(a.stats, "w"), indent=1)
    print(f"autolabel: {dict(stats)}", file=sys.stderr)


if __name__ == "__main__":
    main()
