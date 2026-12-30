"""Synthetic-only smoke tests. Never print captured output or fixture contents."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
CANARY="gh"+"p_"+hashlib.sha256(b"disposable fixture, no authority").hexdigest()[:36]
START=time.monotonic()


def check(ok):
    if not ok:
        raise ValueError()


def invoke(*cmd,rc=0):
    p=subprocess.run(cmd,capture_output=True,timeout=300)
    check(p.returncode==rc and CANARY.encode() not in p.stdout+p.stderr)
    return p.stdout


def stage(name,content):
    Path(name).write_text(content)
    invoke("git","add","--",name)


def commit():
    invoke("git","commit","-qm","disposable test","--no-verify")
    return invoke("git","rev-parse","HEAD").decode().strip()


def scan(*args,rc=0):
    data=invoke(sys.executable,"-I","security/scan.py",*args,rc=rc)
    if rc!=2:
        return json.loads(data)


def test():
    invoke("git","init","-q")
    invoke("git","config","user.email","fixture@example.invalid")
    invoke("git","config","user.name","Fixture")
    invoke("git","config","commit.gpgsign","false")
    invoke("git","config","core.hooksPath",".git/hooks")
    shutil.copytree(HERE,"security",ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(HERE.parent/".pre-commit-config.yaml",".")
    invoke("pre-commit","validate-config")
    invoke("git","config","--unset","core.hooksPath")
    invoke("pre-commit","install")
    stage("sample.py","pass\n")
    base=commit()
    stage("sample.py","print(42)\n")
    invoke("pre-commit","run","security-staged")
    clean=commit()
    scan("gate","--base",base,"--head",clean)
    print("OK clean hook and gate",flush=True)
    stage("example.txt","temporary = "+CANARY+"\n")
    Path("example.txt").write_text("unstaged clean\n")
    check(scan("staged",rc=1)["new_secrets"]>=1)
    Path("example.txt").write_text("temporary = "+CANARY+"\n")
    invoke("git","commit","-qm","must fail",rc=1)
    commit()
    stage("example.txt","removed\n")
    clean2=commit()
    check(scan("gate","--base",clean,"--head",clean2,rc=1)["history_hits"]>=1)
    print("OK index, installed hook, deleted historical canary",flush=True)
    stage("sample.py","import requests\nrequests.get(endpoint, verify=False)  # nosemgrep\n")
    stage("demo.html","<script>eval(location.hash)</script>")
    p=scan("staged",rc=1)
    check(len([k for k in p["new"] if k.startswith("ERROR:")])==2)
    bad=commit()
    scan("gate","--base",clean2,"--head",bad,rc=1)
    stage("sample.py","\n"+Path("sample.py").read_text())
    stage("demo.js","panel.innerHTML = label;\n")
    warn=commit()
    check(scan("gate","--base",bad,"--head",warn)["new"]=={"WARNING:review-js-html":1})
    print("OK Python and inline JS blockers, inherited debt, advisory",flush=True)
    scan("gate","--base","0"*40,"--head",warn,rc=2)
    Path("security/rules.yml").write_text("rules: [")
    scan("staged",rc=2)
    print("OK missing base and broken rules fail closed",flush=True)


if __name__=="__main__":
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            os.environ["PRE_COMMIT_HOME"]=tmp+"/cache"
            os.environ["GIT_CONFIG_GLOBAL"]=os.devnull
            os.environ["GIT_CONFIG_NOSYSTEM"]="1"
            test()
    except Exception as exc:
        import traceback
        print("Fixture failed at test lines", [x.lineno for x in traceback.extract_tb(exc.__traceback__)])
        sys.exit(1)
    print("Synthetic tests passed in %.1fs"%(time.monotonic()-START))
