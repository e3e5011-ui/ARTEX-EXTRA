"""Small synthetic contract tests; never opens the real inputs."""
import csv
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import build_vulndb as build


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='kb-fixture-', dir='/tmp/opencode')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript(Path(build.__file__).with_name('schema.sql').read_text())
        self.builder = build.Builder(self.root, self.db, 0)

    def write(self, name, value):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(value)

    def test_csv_quotes_null_scores_and_non_cve_advisory(self):
        target = self.root / build.CSV_NAME
        target.parent.mkdir(parents=True)
        with target.open('w', newline='') as f:
            writer = csv.DictWriter(f, build.COLUMNS)
            writer.writeheader()
            for rid, cve in [('CVE-2024-1234','CVE-2024-1234'),('GHSA-test-a',''),('OSV-test-b','')]:
                row = {k: '' for k in build.COLUMNS}
                row.update(id=rid,cve_id=cve,title='A "quoted", title',description='line 1, text\nline 2',
                           cwe='CWE-86;CWE-862',kev='no',exploit_available='no',
                           vendor_product='vendor:product;vendor:product')
                writer.writerow(row)
        result = self.builder.import_csv()
        self.assertEqual((result['retained_rows'], result['non_cve_rows']), (3,2))
        self.assertEqual(self.db.execute('SELECT count(*) FROM vuln WHERE cve_id IS NULL AND cvss_score IS NULL').fetchone()[0], 2)
        self.assertEqual(self.db.execute('SELECT description FROM vuln LIMIT 1').fetchone()[0], 'line 1, text\nline 2')
        self.assertEqual(self.db.execute('SELECT count(*) FROM vuln_product').fetchone()[0], 3)

    def test_longest_analysis_retained_tie_uses_first_source_line(self):
        def row(text, cve='CVE-2024-1234'):
            return {'cve_id': cve, 'conversations': [{'from':'human','value':'Describe the issue'}, {'from':'gpt','value':text}]}
        records = [row('short'), row('longest record'), row('longest record'),
                   row('quoted CVE-2024-9999 is only an incidental citation', '')]
        self.write(build.MASTER_NAME, ''.join(json.dumps(x)+'\n' for x in records))
        report = self.builder.import_master()
        self.assertEqual(report['retained_rows'], 1)
        self.assertEqual(report['duplicate_rows_discarded'], 2)
        self.assertEqual(report['rows_without_cve'], 1)
        self.assertEqual(self.db.execute('SELECT analysis,source_line FROM cve_knowledge').fetchone(), ('longest record',2))

    def test_exact_excerpts_and_missing_method_fields(self):
        text = '### Attack Vector\nNetwork access required.\n### Impact\nExact impact.\n### Remediation\nUpgrade to 7.2.\n### References\nhttps://fixture.invalid/advisory'
        obj = {'conversations':[{'from':'gpt','value':text}]}
        fields = build.extract_fields(obj,text)
        self.assertEqual(fields['attack_vector'],'Network access required.')
        self.assertEqual(fields['impact'],'Exact impact.')
        self.assertEqual(fields['remediation'],'Upgrade to 7.2.')
        self.assertEqual(fields['references'],['https://fixture.invalid/advisory'])
        missing = build.extract_fields({},'A description with no method information.')
        self.assertEqual((missing['attack_vector'],missing['impact'],missing['remediation']), ('','',''))

    def test_mapping_requires_explicit_relation(self):
        self.db.execute("INSERT INTO mitre_technique VALUES ('T1190','Fixture','A weakness discussion mentions CWE-862 without a relationship.','[]','[]','','{}','fixture',1)")
        for i, output in enumerate(['CWE-862 and T1190 are mentioned separately.',
                                    'CWE-862 maps to T1190'],1):
            self.builder.guide({'instruction':'Analyze CVE-2024-1234','output':output},
                               'fixture/instruction.json',i,'cve-instruction')
        result = self.builder.explicit_mappings()
        self.assertEqual(result['retained_edges'],1)
        self.assertEqual(self.db.execute('SELECT source_record,evidence FROM cwe_technique').fetchone(),(2,'CWE-862 maps to T1190'))

    def test_instruction_citation_does_not_assign_method_to_another_cve(self):
        self.builder.guide({'instruction':'Analyze CVE-2024-1234','output':'Compare to CVE-2024-9999.'},
                           'fixture/instruction.json',1,'cve-instruction')
        self.assertEqual(self.db.execute('SELECT cve_id FROM guide_cve').fetchall(), [('CVE-2024-1234',)])

    def test_ambiguous_question_is_not_assigned(self):
        self.assertIsNone(build.cve_id({'conversations':[{'from':'human','value':'Compare CVE-2024-1234 and CVE-2024-9999'}]}))
        self.assertEqual(build.cve_id({'cve_id':' CVE-2024-1234 '}), 'CVE-2024-1234')

    def test_reference_parentheses_are_preserved(self):
        text='See [advisory](https://fixture.invalid/a(b)) and https://fixture.invalid/a(b).'
        self.assertEqual(build.reference_urls(text),['https://fixture.invalid/a(b)'])

    def test_capec_cooccurrence_is_not_a_link(self):
        found = build.scan_capec('Allocation of Resources Without Limits (CWE-770) can cause Excessive Allocation (CAPEC-130) via a crafted request.')
        self.assertEqual(found['mentions'], 1)
        self.assertEqual(found['distinct_ids'], ['CAPEC-130'])
        self.assertEqual({k: len(v) for k, v in found['explicit_links'].items()},
                         {'cwe->capec': 0, 'capec->cwe': 0, 'capec->tech': 0, 'tech->capec': 0})

    def test_capec_explicit_link_clauses_are_counted(self):
        self.assertEqual(len(build.scan_capec('CWE-862 maps to CAPEC-100')['explicit_links']['cwe->capec']), 1)
        self.assertEqual(len(build.scan_capec('CAPEC-100 is mapped to CWE-862')['explicit_links']['capec->cwe']), 1)
        self.assertEqual(len(build.scan_capec('CAPEC-100 corresponds to T1190')['explicit_links']['capec->tech']), 1)
        self.assertEqual(len(build.scan_capec('T1190 maps to CAPEC-100')['explicit_links']['tech->capec']), 1)

    def test_import_master_records_capec_scan(self):
        def row(text, cve='CVE-2024-1234'):
            return {'cve_id': cve, 'conversations': [{'from':'human','value':'Describe the issue'}, {'from':'gpt','value':text}]}
        records = [row('CWE-770 causes Excessive Allocation (CAPEC-130).'),
                   row('CWE-862 maps to CAPEC-100.', 'CVE-2024-5678')]
        self.write(build.MASTER_NAME, ''.join(json.dumps(x)+'\n' for x in records))
        result = self.builder.import_master()
        self.assertEqual(result['capec']['records_with_capec'], 2)
        self.assertEqual(result['capec']['total_capec_mentions'], 2)
        self.assertEqual(result['capec']['distinct_capec_ids'], 2)
        self.assertEqual(result['capec']['explicit_link_clauses']['cwe->capec'], 1)
        self.assertEqual(result['capec']['explicit_link_clauses']['capec->tech'], 0)


if __name__ == '__main__':
    unittest.main()
