"""Run only from a trusted policy checkout with python3 -I. Output counts only."""
import argparse
from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

POLICY = Path(__file__).resolve().parent
ENV = {}
PHASE = "setup"
LANG = {".py":"py",".pyi":"py",".js":"js",".jsx":"jsx",".mjs":"js",".cjs":"js",
        ".ts":"ts",".tsx":"tsx",".sh":"sh",".bash":"sh"}


def require(ok):
    if not ok:
        raise ValueError()


def run(cmd, cwd=None, codes=(0,)):
    global PHASE
    PHASE = cmd[0]
    p = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, timeout=240)
    require(p.returncode in codes)
    return p


def git(*args):
    return run(["git",*args]).stdout


def revision(name):
    require(re.fullmatch(r"[a-f0-9]{40}",name))
    require(git("rev-parse","--verify",name+"^{commit}").decode().strip()==name)
    return name


def leaks(mode,target,options=()):
    cmd = ["gitleaks",mode,"--no-banner","--redact=100","--exit-code=10",
           "--config",str(POLICY/"gitleaks.toml"),"--ignore-gitleaks-allow",
           "--gitleaks-ignore-path",ENV["HOME"]+"/empty.ignore","--no-color",
           "--report-format=json","--report-path=-","--timeout=210",*options,str(target)]
    p=run(cmd,codes=(0,10))
    for line in p.stderr.splitlines():
        if re.search(rb"\b(ERR|FTL|WRN|ERROR|WARN)\b",line):
            require(p.returncode==10 and re.search(rb"\bWRN\s+leaks found:\s*\d+\s*$",line))
    rows=json.loads(p.stdout)
    require(b"fatal:" not in p.stderr.lower())
    require(isinstance(rows,list) and bool(rows)==(p.returncode==10))
    # Private in-memory comparison only. No serialized matches, paths, secrets or fingerprints leave the process.
    return rows


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.code=[]
        self.inside=False

    def handle_starttag(self,tag,attrs):
        if tag=="script":
            kind=(dict(attrs).get("type") or "").lower()
            self.inside=kind in ("","module","text/javascript","application/javascript")
        for name,value in attrs:
            if name.startswith("on") and value:
                self.code.append("function handler(event){\n"+value+"\n}")

    def handle_endtag(self,tag):
        if tag=="script":
            self.inside=False

    def handle_data(self,data):
        if self.inside and data.strip():
            self.code.append(data)


def tree(ref,paths):
    files={}
    if not ref:
        return files
    for item in git("ls-tree","-rz",ref).split(b"\0"):
        if not item:
            continue
        hdr,path=item.split(b"\t",1)
        if paths is not None and path not in paths:
            continue
        mode,kind,oid=hdr.split()
        require(kind==b"blob" and mode in (b"100644",b"100755"))
        files[path]=oid.decode()
    return files


def code_scan(files,root,broad=False):
    targets={}
    counts=Counter()
    for index,(path,oid) in enumerate(files.items()):
        suffix=Path(os.fsdecode(path)).suffix.lower()
        ext=LANG.get(suffix)
        if not ext and suffix not in (".htm",".html"):
            continue
        data=git("cat-file","blob",oid)
        if ext:
            blocks=[data]
        else:
            parser=Scripts()
            parser.feed(data.decode())
            parser.close()
            blocks=[s.encode() for s in parser.code]
            ext="js"
        for part,block in enumerate(blocks):
            name=f"src{index}_{part}.{ext}"
            counts[ext]+=1
            (root/name).write_bytes(block)
            targets[name]=path
    if not targets:
        # Even a docs-only change must not mask a broken ruleset.
        (root/"empty.py").write_text("pass\n")
        targets["empty.py"]=b""
    cmd=["semgrep","scan","--config",str(POLICY/"rules.yml"),"--oss-only",
         "--metrics=off","--disable-version-check","--strict","--disable-nosem",
         "--no-rewrite-rule-ids","--no-git-ignore","--max-target-bytes=0","--jobs=1",
         "--timeout=25","--json","--quiet","."]
    if broad:
        cmd[2:2]=["--config",str(POLICY/"nightly.yml")]
    result=json.loads(run(cmd,cwd=root).stdout)
    require(result["errors"]==[] and {Path(p).name for p in result["paths"]["scanned"]}==set(targets))
    matches=Counter()
    for row in result["results"]:
        name=Path(row["path"]).name
        code=(root/name).read_bytes()
        start,end=row["start"]["offset"],row["end"]["offset"]
        require(0<=start<end<=len(code))
        level=row["extra"]["severity"]
        rule=row["check_id"]
        require(level in ("ERROR","WARNING") and re.fullmatch("[a-z0-9-]+",rule))
        # Multiplicity matters. Line-only moves of the same expression retain baseline status.
        matches[level,rule,targets[name],sha256(code[start:end]).digest()]+=1
    return matches,dict(counts)


def summarize(matches):
    out=Counter()
    for (level,rule,_,_),n in matches.items():
        out[level+":"+rule]+=n
    return dict(out)


def scan(args,tmp):
    ENV.update(PATH=os.environ["PATH"],HOME=str(tmp),GOMAXPROCS="2",OMP_NUM_THREADS="1",
               SEMGREP_SEND_METRICS="off",SEMGREP_ENABLE_VERSION_CHECK="0",
               SEMGREP_SETTINGS_FILE=str(tmp/"settings.yml"),GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_NO_REPLACE_OBJECTS="1",
               TMPDIR=str(tmp),LANG="C.UTF-8",PYTHONDONTWRITEBYTECODE="1")
    (tmp/"empty.ignore").touch()
    for tool,pin in (("gitleaks","8.30.1"),("semgrep","1.190.0")):
        version=run([tool,"version" if tool=="gitleaks" else "--version"],cwd=tmp)
        require(version.stdout.decode().strip()==pin)
    if args.mode=="staged" and "GIT_INDEX_FILE" in os.environ:
        ENV["GIT_INDEX_FILE"]=os.path.abspath(os.environ["GIT_INDEX_FILE"])
    require(git("rev-parse","--show-toplevel").rstrip()==os.fsencode(os.getcwd()))
    require(git("rev-parse","--is-shallow-repository").strip()==b"false")
    mode=args.mode
    head=run(["git","rev-parse","--verify","-q","HEAD"],codes=(0,1)).stdout.decode().strip() or None
    old=None
    paths=None
    revs=None
    if mode=="staged":
        old=head
        tip=git("write-tree").decode().strip()
        if old:
            paths=set(git("diff-tree","-r","--no-renames","--name-only","-z",old,tip).split(b"\0"))
    else:
        tip=revision(args.head or head)
        if mode=="gate":
            old=revision(args.base)
            revs=old+".."+tip
        elif mode=="full":
            revs="--all"
    report={"mode":mode}
    history=0
    if revs:
        count=int(git("rev-list","--count",revs))
        report["commits"]=count
        if count:
            history=len(leaks("git",".",["--log-opts="+revs+" --full-history -m --no-renames --no-ext-diff --no-textconv"]))
        report["history_hits"]=history
        if mode=="full":
            # Additional raw-blob coverage catches content omitted from patches.
            objects=git("rev-list","--objects","--no-object-names","--all").splitlines()
            blobs=tmp/"blobs"
            blobs.mkdir()
            n=0
            for oid in objects:
                if git("cat-file","-t",oid).strip()==b"blob":
                    (blobs/f"{n}.txt").write_bytes(git("cat-file","blob",oid))
                    n+=1
            report.update(blobs=n,blob_hits=len(leaks("dir",blobs)))
    files=tree(tip,paths)
    before=tree(old,paths)
    report["tracked"]=len(files)
    hits={"before":Counter(),"after":Counter()}
    # Pair path-aware rules with neutral aliases for ignored extensions. Never follow links.
    for label,batch in (("before",before),("after",files)):
        if not batch:
            continue
        folder=tmp/label
        folder.mkdir()
        named=tmp/(label+"-paths")
        named.mkdir()
        alias={}
        for i,(path,oid) in enumerate(batch.items()):
            name=f"file{i}.txt"
            original=Path(os.fsdecode(path))
            require(not original.is_absolute() and ".." not in original.parts and
                    ".git" not in original.parts and str(original)==os.fsdecode(path))
            data=git("cat-file","blob",oid)
            (folder/name).write_bytes(data)
            alias[name]=path
            (named/original).parent.mkdir(parents=True,exist_ok=True)
            (named/original).write_bytes(data)
        for source in (folder,named):
            counts=Counter()
            for row in leaks("dir",source):
                found=Path(row["File"])
                rel=found.relative_to(source) if found.is_absolute() else found
                path=alias[rel.name] if source==folder else os.fsencode(rel)
                require(path in batch)
                data=git("cat-file","blob",batch[path]).split(b"\n")
                start,end=row["StartLine"],row["EndLine"]
                require(0<=start<=end<=len(data))
                # Hash matched lines in memory. A path-only rule may have no span.
                span=sha256(b"\n".join(data[max(0,start-1):end])).digest()
                counts[row["RuleID"],path,span]+=1
            hits[label]|=counts
        report[label+"_hits"]=sum(hits[label].values())
    after=tmp/"source"
    after.mkdir()
    matches,report["units"]=code_scan(files,after,mode in ("full","snapshot"))
    debt=Counter()
    if before:
        baseline=tmp/"baseline"
        baseline.mkdir()
        debt,_=code_scan(before,baseline)
    fresh=matches-debt
    report["findings"]=summarize(matches)
    report["new"]=summarize(fresh) if old else None
    block=any(k[0]=="ERROR" for k in fresh) or history or report.get("blob_hits",0)
    new_secrets=sum((hits["after"]-hits["before"]).values())
    if old:
        report["new_secrets"]=new_secrets
    return report,1 if block or new_secrets else 0


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["full","snapshot","gate","staged"])
    parser.add_argument("--base")
    parser.add_argument("--head")
    args=parser.parse_args()
    start=time.monotonic()
    try:
        with tempfile.TemporaryDirectory() as temp:
            report,rc=scan(args,Path(temp))
    except Exception:
        print("SECURITY ERROR: "+PHASE+" or coverage validation failed. Check pins, refs, parser and tool availability privately.")
        return 2
    report.update(seconds=round(time.monotonic()-start,2),exit=rc)
    print(json.dumps(report,sort_keys=True))
    return rc


if __name__=="__main__":
    sys.exit(main())
