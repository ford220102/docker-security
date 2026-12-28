"""Upload every validated current scan shard, verify GitHub's ingestion status.

This is run only in the GitHub-hosted reporting job. It never dismisses alerts,
changes repository settings, or transmits an unvalidated/partial scan batch.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
try:
    from .sarif_partition import MAX_GZIP_BYTES, MAX_RESULTS, category_prefix, load_sarif
    from .scan_report import merge, read_json, SCANNERS
except ImportError:  # standalone CLI in GitHub Actions
    from sarif_partition import MAX_GZIP_BYTES, MAX_RESULTS, category_prefix, load_sarif
    from scan_report import merge, read_json, SCANNERS


def plan(root, expected_images):
    root = Path(root).resolve()
    expected = {(i,s) for i in expected_images for s in SCANNERS}
    paths = sorted(root.rglob('scan-results-*.json'))
    report = merge(paths, len(expected), expected_images)
    scans = {(r['image'],r['scanner']):r for r in report['images']}
    manifest_pairs = set()
    categories = set()
    uploads = []
    for path in sorted(root.rglob('manifest.json')):
        m = read_json(path)
        rows = m['uploads']; scanner = m['scanner']; count = m['shards_per_image']
        if count != 2 or len(rows) != count or len({r['image'] for r in rows}) != 1:
            raise ValueError(f'wrong shard configuration: {path}')
        image = rows[0]['image']; pair = (image,scanner)
        if pair not in expected or pair in manifest_pairs:
            raise ValueError(f'duplicate or unknown manifest: {pair}')
        manifest_pairs.add(pair)
        prefix = category_prefix(scanner,image)
        expected_categories = {f'{prefix}/shard-{i:02d}' for i in range(count)}
        if {r['category'] for r in rows} != expected_categories:
            raise ValueError('wrong shard category set')
        total=0
        for row in rows:
            relative=Path(row['path']);file=path.parent/relative
            if relative.is_absolute() or len(relative.parts)!=1 or relative.suffix!='.sarif' or file.is_symlink() or file.resolve().parent!=path.parent.resolve():
                raise ValueError('unsafe SARIF manifest path')
            raw=file.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=row['sha256']:
                raise ValueError('SARIF file changed')
            sarif=load_sarif(file);run=sarif['runs'][0]
            if run['automationDetails']['id']!=row['category']+'/' or row['category'] in categories:
                raise ValueError('wrong or duplicate SARIF automation identity')
            if run['tool']['driver']['name']!=m['tool']:
                raise ValueError('SARIF tool changed')
            n=len(run['results']);compressed=gzip.compress(raw,compresslevel=6,mtime=0)
            if n!=row['result_count'] or n>MAX_RESULTS or len(compressed)>MAX_GZIP_BYTES or len(compressed)!=row['gzip_bytes']:
                raise ValueError('SARIF count/size mismatch')
            categories.add(row['category']);total+=n
            uploads.append((file,row['category'],n,m['tool']))
        if total!=m['input_result_count'] or total!=m['output_result_count']:
            raise ValueError('incomplete SARIF manifest')
        # JSON and SARIF were produced by the same scanner invocation/source.
        # A count mismatch is not a clean scan: retain raw artifacts instead.
        if total!=len(scans[pair]['results']):
            raise ValueError(f'normalized and SARIF counts differ: {pair}')
    if manifest_pairs!=expected:
        raise ValueError(f'Incomplete SARIF matrix: missing {expected-manifest_pairs}')
    return uploads


def api(method,path,payload=None):
    args=['gh','api','--method',method,path]
    if payload is not None:args+=['--input','-']
    proc=subprocess.run(args,input=json.dumps(payload) if payload is not None else None,text=True,capture_output=True,timeout=60)
    if proc.returncode:
        raise RuntimeError(f'GitHub SARIF API {method} failed (rc {proc.returncode}): {proc.stderr.strip()[:500]}')
    return json.loads(proc.stdout)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('directory');ap.add_argument('images');ap.add_argument('receipt');ap.add_argument('--check-only',action='store_true');args=ap.parse_args()
    images=read_json(args.images)
    if not isinstance(images,list) or not all(isinstance(x,str) and x for x in images) or len(set(images))!=len(images):raise ValueError('invalid expected image inventory')
    uploads=plan(args.directory,images)
    print(f'Validated {len(uploads)} shards containing {sum(r[2] for r in uploads)} findings; no files omitted.')
    if args.check_only:return
    repo,sha,ref=(os.environ[k] for k in ('GITHUB_REPOSITORY','GITHUB_SHA','GITHUB_REF'))
    if repo!='ford220102/docker-security' or ref!='refs/heads/main' or len(sha)!=40:
        raise ValueError('upload is restricted to this repository main ref')
    out=Path(args.receipt);receipt=[]
    def save():out.write_text(json.dumps({'commit':sha,'ref':ref,'uploads':receipt},indent=2)+'\n')
    for file,category,n,tool in uploads:
        raw=file.read_bytes();payload={'commit_sha':sha,'ref':ref,'sarif':base64.b64encode(gzip.compress(raw,compresslevel=6,mtime=0)).decode(),'tool_name':tool}
        r=api('POST',f'repos/{repo}/code-scanning/sarifs',payload)
        sid=r.get('id');
        if not isinstance(sid,str) or not sid:raise ValueError('missing SARIF ingestion ID')
        receipt.append({'category':category,'id':sid,'result_count':n,'status':'submitted'});save();time.sleep(1)
    # GitHub ingestion is asynchronous; a successful POST is not a passing scan.
    for retry in range(6):
        pending=[r for r in receipt if r['status']!='complete'];
        if not pending:break
        if retry:time.sleep(15)
        for row in pending:
            s=api('GET',f'repos/{repo}/code-scanning/sarifs/{row["id"]}');status=s.get('processing_status');row['status']=status;row['errors']=s.get('errors') or [];save()
            if status=='failed' or row['errors']:raise RuntimeError(f"SARIF ingestion failed for {row['category']}: {row['errors']}")
    if any(r['status']!='complete' for r in receipt):raise RuntimeError('SARIF ingestion not confirmed for every shard')
    print('ALL SARIF INGESTED',len(receipt))

if __name__=='__main__':main()
