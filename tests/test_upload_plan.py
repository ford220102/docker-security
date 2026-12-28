import json
from pathlib import Path
import tempfile
import unittest
from scripts.sarif_partition import partition
from scripts.scan_report import normalize
from scripts.upload_sarif import plan

class UploadPlan(unittest.TestCase):
    def build(self, root):
        image='example/test:1';digest='sha256:'+'1'*64
        for scanner,tool,report in [('trivy','Trivy',{'SchemaVersion':2,'Results':[{'Target':'test','Vulnerabilities':[{'VulnerabilityID':'CVE-test','Severity':'HIGH'}]}]}),('grype','Grype',{'descriptor':{'name':'grype'},'matches':[{'vulnerability':{'id':'CVE-test','severity':'High'},'artifact':{'name':'test','version':'1'}}]})]:
            (root/f'scan-results-{scanner}.json').write_text(json.dumps(normalize(report,image,scanner,digest)))
            sarif={'version':'2.1.0','runs':[{'tool':{'driver':{'name':tool,'rules':[{'id':'CVE-test'}]}},'results':[{'ruleId':'CVE-test','ruleIndex':0,'message':{'text':'test'},'locations':[{'physicalLocation':{'artifactLocation':{'uri':'image/test'}}}]}]}]}
            src=root/f'{scanner}.sarif';src.write_text(json.dumps(sarif));partition(src,root/f'{scanner}-shards',scanner,image)
        return image

    def test_complete_plan_and_empty_slots(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);image=self.build(root);uploads=plan(root,[image]);self.assertEqual(len(uploads),4);self.assertEqual(sum(r[2] for r in uploads),2);self.assertEqual(len({r[1] for r in uploads}),4)

    def test_missing_modified_or_count_mismatch_fails_before_upload(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);image=self.build(root);path=root/'trivy-shards/shard-00.sarif';old=path.read_bytes();path.write_bytes(old+b' ')
            with self.assertRaises(ValueError):plan(root,[image])
            path.write_bytes(old);report=root/'scan-results-trivy.json';vals=json.loads(report.read_text());vals['results']=[];vals['summary']['high']=0;report.write_text(json.dumps(vals))
            with self.assertRaises(ValueError):plan(root,[image])
