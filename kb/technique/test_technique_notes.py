"""Synthetic importer/CLI tests and pinned README-derived PhantomCtx checks."""

import copy
import csv
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import build_vulndb as build
from technique_notes import EVIDENCE_FIELDS, Supplement, TEXT_FIELDS


class TechniqueNoteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='technique-notes-', dir='/tmp/opencode')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.inputs = self.root / 'original-inputs'
        self.sources = self.root / 'readonly-evidence'
        self.sources.mkdir()
        text = '# Fixture\nSynthetic technique prose.\nhttps://fixture.invalid/reference\n'
        (self.sources / 'README.md').write_text(text)
        self.document = {'format_version': 1, 'notes': [{
            **{key: f'Synthetic {key}.' for key in TEXT_FIELDS},
            'technique_id': 'T1574.001',
            'modes': [{'name': 'inspect', 'summary': 'Synthetic inspection.', 'recommended': False}],
            'sources': [{'file': 'README.md', 'bytes': len(text.encode()),
                         'sha256': hashlib.sha256(text.encode()).hexdigest(),
                         'urls': ['https://fixture.invalid/reference']}],
            'field_evidence': {key: [{'source': 'README.md', 'section': 'Fixture',
                                      'line_start': 2, 'line_end': 2}]
                               for key in EVIDENCE_FIELDS}}]}
        self.path = self.root / 'curated.json'
        self.write_document()
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript(Path(build.__file__).with_name('schema.sql').read_text())
        self.db.execute("INSERT INTO mitre_technique VALUES ('T1574.001','Fixture','','[]','[]','','{}','fixture',1)")

    def write_document(self, document=None):
        self.path.write_text(json.dumps(document or self.document))

    def supplement(self):
        return Supplement(self.path, self.sources)

    def original_inputs(self):
        data = self.inputs / build.DATA_DIR
        data.mkdir(parents=True)
        objects = {
            'mitre-attack-techniques.json': [{'id': 'T1574.001', 'name': 'Fixture',
                                             'tactics': ['fixture-tactic']}],
            'mitre-attack-tactics.json': [{'id': 'TA0001', 'name': 'Fixture',
                                         'shortname': 'fixture-tactic'}],
            'mitre-attack-groups.json': [],
            'cve-instruction-dataset.json': [], 'cve-instruction-dataset-2.json': [],
            'mitre-attack-instruction-dataset.json': [], 'defense-guides.json': []}
        for name, value in objects.items():
            (data / name).write_text(json.dumps(value))
        (self.inputs / build.MASTER_NAME).write_text(json.dumps(
            {'cve_id': 'CVE-2026-1234', 'output': 'Synthetic knowledge.'}) + '\n')
        for name in ('Cybersecurity-ShareGPT.jsonl', 'real_vulnerability_intelligence_expansion.jsonl'):
            (data / name).write_text('')
        csv_path = self.inputs / build.CSV_NAME
        csv_path.parent.mkdir(parents=True)
        with csv_path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, build.COLUMNS)
            writer.writeheader()
            writer.writerow({**dict.fromkeys(build.COLUMNS, ''),
                             'id': 'CVE-2026-1234', 'cve_id': 'CVE-2026-1234',
                             'title': 'Synthetic', 'kev': 'no', 'exploit_available': 'no'})
        for name, value in [('merge_stats_2025_2020.json', '{}'), ('README.md', '# Fixture\n')]:
            (csv_path.parent / name).write_text(value)
        for index in range(8):
            path = self.inputs / f'cybersec/domain-{index}/playbook.json'
            path.parent.mkdir(parents=True)
            path.write_text('[]')

    def cli(self, output, *extra, supplement=True):
        command = [sys.executable, '-B', str(Path(build.__file__)),
                   '--input-root', str(self.inputs), '--output', str(output)]
        if supplement:
            command += ['--technique-notes', str(self.path), '--technique-source-root', str(self.sources)]
        return subprocess.run(command + list(extra), text=True, capture_output=True, timeout=60)

    def test_insert_primary_key_foreign_key_and_provenance(self):
        result = self.supplement().insert(self.db)
        self.assertEqual(result['retained_rows'], 1)
        row = self.db.execute('SELECT technique_id,sources_json,field_evidence_json FROM technique_notes').fetchone()
        self.assertEqual(row[0], 'T1574.001')
        self.assertEqual(json.loads(row[1]), self.document['notes'][0]['sources'])
        evidence = json.loads(row[2])
        self.assertEqual(set(evidence), EVIDENCE_FIELDS)
        expected = hashlib.sha256(b'Synthetic technique prose.\n').hexdigest()
        self.assertTrue(all(spans[0]['excerpt_sha256'] == expected for spans in evidence.values()))
        with self.assertRaises(sqlite3.IntegrityError):
            self.supplement().insert(self.db)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE technique_notes SET technique_id='T9999'")

    def test_unknown_mitre_is_rejected_without_partial_import(self):
        document = copy.deepcopy(self.document)
        document['notes'].append(copy.deepcopy(document['notes'][0]))
        document['notes'][1]['technique_id'] = 'T9999'
        self.write_document(document)
        with self.assertRaisesRegex(ValueError, 'unknown MITRE'):
            self.supplement().insert(self.db)
        self.assertEqual(self.db.execute('SELECT count(*) FROM technique_notes').fetchone()[0], 0)

    def test_source_mutation_is_rejected_before_import(self):
        (self.sources / 'README.md').write_text('# Changed\n')
        with self.assertRaisesRegex(ValueError, 'hash/size mismatch'):
            self.supplement()

    def test_source_mutation_during_build_is_rejected(self):
        supplement = self.supplement()
        (self.sources / 'README.md').write_text('# Changed\n')
        with self.assertRaisesRegex(ValueError, 'changed during build'):
            supplement.verify_unchanged()

    def test_bad_content_evidence_and_path_escape_are_rejected(self):
        def mutate(field, value):
            doc = copy.deepcopy(self.document)
            doc['notes'][0][field] = value
            return doc
        outside = self.root / 'outside.md'
        outside.write_text('Outside source.')
        (self.sources / 'symlink.md').symlink_to(outside)
        bad_sources = []
        for name in ('../outside.md', str(outside), 'source.c', 'symlink.md'):
            source = copy.deepcopy(self.document['notes'][0]['sources'])
            source[0]['file'] = name
            bad_sources.append(source)
        documents = [mutate('sources', value) for value in bad_sources]
        documents += [mutate('mechanism_summary', ''), mutate('example', '```c\nint main() {}\n```'),
                      mutate('example', 'PhantomCtx.exe -m spawn'), mutate('field_evidence', {}),
                      mutate('technique_id', "T1574.001' OR 1=1"), mutate('modes', [])]
        for field, value in [('line_end', 999), ('line_start', 0), ('section', 'Missing heading')]:
            document = copy.deepcopy(self.document)
            document['notes'][0]['field_evidence']['example'][0][field] = value
            documents.append(document)
        document = copy.deepcopy(self.document)
        document['notes'][0]['sources'][0]['urls'] = ['https://fixture.invalid/not-present']
        documents.append(document)
        for index, document in enumerate(documents):
            with self.subTest(case=index):
                self.write_document(document)
                with self.assertRaises(ValueError):
                    self.supplement()

    def test_cli_synthetic_build_and_separate_manifests(self):
        self.original_inputs()
        output = self.root / 'synthetic.db'
        result = self.cli(output, '--limit', '1')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(output.with_suffix('.build.json').read_text())
        self.assertEqual(len(report['inputs']), 21)
        self.assertEqual(len(report['supplemental_inputs']), 2)
        self.assertEqual(report['counts']['technique_notes'], 1)
        self.assertEqual(report['counts']['vuln'], 1)
        with sqlite3.connect(output) as conn:
            self.assertEqual(conn.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
            self.assertEqual(conn.execute('PRAGMA foreign_key_check').fetchall(), [])
            self.assertEqual(conn.execute('SELECT technique_id FROM technique_notes').fetchall(), [('T1574.001',)])
            self.assertEqual(conn.execute('SELECT cve_id FROM vuln').fetchall(), [('CVE-2026-1234',)])

    def test_cli_copy_preserves_base_and_old_metadata(self):
        self.original_inputs()
        base = self.root / 'base.db'
        result = self.cli(base, '--limit', '1', supplement=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # A historical core-v1 DB has no optional technique table.
        with sqlite3.connect(base) as conn:
            conn.execute('DROP TABLE technique_notes')
        before = hashlib.sha256(base.read_bytes()).hexdigest()
        output = self.root / 'copy.db'
        result = self.cli(output, '--base-database', str(base))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(hashlib.sha256(base.read_bytes()).hexdigest(), before)
        with sqlite3.connect(base) as original, sqlite3.connect(output) as candidate:
            for table in ('vuln', 'cve_knowledge', 'mitre_technique'):
                self.assertEqual(original.execute(f'SELECT * FROM {table}').fetchall(),
                                 candidate.execute(f'SELECT * FROM {table}').fetchall())
            old = original.execute("SELECT value FROM metadata WHERE key='build_report'").fetchone()
            self.assertEqual(old, candidate.execute("SELECT value FROM metadata WHERE key='build_report'").fetchone())
            self.assertIsNotNone(candidate.execute("SELECT value FROM metadata WHERE key='technique_notes_report'").fetchone())
        verification = self.root / 'copy-verification.json'
        result = subprocess.run([sys.executable, '-B', str(Path(build.__file__).with_name('verify_technique_notes.py')),
                                 '--database', str(output), '--base-database', str(base),
                                 '--supplement', str(self.path), '--source-root', str(self.sources),
                                 '--report', str(verification)], text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        checked = json.loads(verification.read_text())
        self.assertTrue(checked['passed'])
        self.assertIn('knowledge_fts_idx', checked['core_data_comparison'])

    def test_cli_protects_sources_and_preserves_existing_output_on_failure(self):
        self.original_inputs()
        base = self.root / 'base.db'
        result = self.cli(base, '--limit', '1', supplement=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        before = hashlib.sha256(base.read_bytes()).hexdigest()
        result = self.cli(base, '--base-database', str(base))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must not overwrite', result.stderr)
        result = self.cli(self.sources / 'overwrite.db', '--limit', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.sources / 'overwrite.db').exists())
        result = self.cli(self.root / 'ignored.db', '--report', str(self.path), '--limit', '1')
        self.assertNotEqual(result.returncode, 0)
        document = copy.deepcopy(self.document)
        document['notes'][0]['technique_id'] = 'T9999'
        self.write_document(document)
        result = self.cli(base, '--limit', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unknown MITRE', result.stderr)
        self.assertEqual(hashlib.sha256(base.read_bytes()).hexdigest(), before)
        self.assertFalse(base.with_suffix('.db.building').exists())

    def test_copy_rejects_wal_snapshot(self):
        base = self.root / 'wal-base.db'
        conn = sqlite3.connect(base)
        self.addCleanup(conn.close)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('CREATE TABLE fixture (id INTEGER)')
        conn.commit()
        output = self.root / 'wal-copy.db'
        result = self.cli(output, '--base-database', str(base))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('non-WAL snapshot', result.stderr)
        self.assertFalse(output.exists())


class PhantomCtxDerivedTests(unittest.TestCase):
    path = Path(__file__).with_name('supplements') / 'phantomctx.json'

    def test_method_content_keeps_mapping_constraints_and_source_claims(self):
        document = json.loads(self.path.read_text())
        self.assertEqual(len(document['notes']), 1)
        note = document['notes'][0]
        self.assertEqual(note['technique_id'], 'T1574.001')
        for field, terms in {
            'mechanism_summary': ['SxS manifest redirection', 'section view', 'PEB.ActivationContextData', 'IAT', 'LoadLibrary'],
            'edr_evasion': ['NtUnmapViewOfSection', 'NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'CreateActCtxW', 'NtReadVirtualMemory', '作者'],
            'prerequisites': ['绝对路径', 'DLL redirection', '权限'],
            'example': ['mpnotify.exe', 'ADVAPI32.dll', '导出转发', 'Windows 11', 'Elastic Cloud XDR', '作者'],
            'limitations': ['未编译或运行', '未独立复现', 'runtime'],
            'mapping_evidence': ['T1574.001', 'CVE', 'Kudaes/Eclipse']}.items():
            for term in terms:
                with self.subTest(field=field, term=term):
                    self.assertIn(term, note[field])
        self.assertEqual([mode['name'] for mode in note['modes']], ['recon', 'spawn', 'runtime'])
        self.assertEqual([mode['name'] for mode in note['modes'] if mode['recommended']], ['spawn'])
        serialized = json.dumps(note)
        for token in ('```', '#include', '#pragma', 'PhantomCtx.exe -', 'int main(', 'payload.c'):
            self.assertNotIn(token, serialized)

    def test_pinned_readme_spans_and_required_facts(self):
        root = Path(os.environ.get('PHANTOMCTX_SOURCE_ROOT', '/home/hatch/workspace/kb-additions-review/PhantomCtx'))
        if not root.exists():
            self.skipTest('set PHANTOMCTX_SOURCE_ROOT to check the external read-only README')
        supplement = Supplement(self.path, root)
        text = (root / 'README.md').read_text()
        note = supplement.notes[0]
        self.assertIn('https://attack.mitre.org/techniques/T1574/001/', text)
        self.assertEqual(set(note['field_evidence']), EVIDENCE_FIELDS)
        lines = text.splitlines()
        for field, tokens in {
            'mechanism_summary': ['SxS manifest redirection', 'exact same memory address', 'PEB.ActivationContextData'],
            'edr_evasion': ['NtUnmapViewOfSection', 'NtWriteVirtualMemory', 'NtReadVirtualMemory', 'CreateActCtxW'],
            'modes': ['## Recon', '## Spawn (recommended)', '## Runtime'],
            'prerequisites': ['IAT', 'without an absolute path', 'PROCESS_VM_READ'],
            'example': ['mpnotify.exe', 'ADVAPI32.dll', 'proxying', 'No alerts were generated'],
            'mapping_evidence': ['T1574/001/', 'Kudaes/Eclipse']}.items():
            spans = note['field_evidence'][field]
            excerpts = '\n'.join('\n'.join(lines[x['line_start']-1:x['line_end']]) for x in spans)
            for token in tokens:
                with self.subTest(field=field, token=token):
                    self.assertIn(token, excerpts)


if __name__ == '__main__':
    unittest.main()
