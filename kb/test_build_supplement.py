"""Transactional supplement contracts, using only a tiny local SQLite fixture."""
import hashlib
import json
from pathlib import Path
import sqlite3
import unittest

import build_supplement as supplement
import build_vulndb as build
from verify_supplement import compare_rows


class SupplementTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript(Path(build.__file__).with_name('schema.sql').read_text())
        columns = list(self.db.execute('PRAGMA table_info(vuln)'))
        values = {row[1]: '' for row in columns if row[3]}
        values.update(id=supplement.CVE_ID, cve_id=supplement.CVE_ID,
                      source_row=1, kev='no', exploit_available='no',
                      description='original fixture description', cwe='CWE-94')
        self.db.execute('INSERT INTO vuln (' + ','.join('"'+key+'"' for key in values) +
                        ') VALUES (' + ','.join('?' for _ in values) + ')', tuple(values.values()))
        self.db.execute("INSERT INTO metadata VALUES ('fixture','unchanged')")
        self.db.commit()
        self.prepared = supplement.load_supplement()

    def rows(self):
        return self.db.execute(supplement.SELECT_ROW, (supplement.CVE_ID,)).fetchall()

    def test_incremental_fields_fts_and_untouched_vuln(self):
        before = self.db.execute('SELECT * FROM vuln').fetchall()
        result = supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual(result['added_rows'], 1)
        self.assertEqual(self.db.execute('SELECT * FROM vuln').fetchall(), before)
        self.assertEqual(self.db.execute('SELECT * FROM metadata').fetchall(), [('fixture', 'unchanged')])
        self.assertEqual(len(self.rows()), 1)
        row = dict(zip(supplement.COLUMNS, self.rows()[0]))
        for field, heading in [('attack_vector', 'Attack Vector'), ('impact', 'Impact'),
                               ('remediation', 'Remediation')]:
            evidence = json.loads(row['field_evidence_json'])[field]
            self.assertEqual(evidence[0]['excerpt'], row[field])
            self.assertIn('### '+heading+'\n'+row[field], row['analysis'])
        self.assertIn('Method Summary', row['analysis'])
        self.assertIn('KNOWN_WINSXS', row['analysis'])
        self.assertIn('winsxs_list.txt', row['analysis'])
        self.db.execute("INSERT INTO knowledge_fts(knowledge_fts,rank) VALUES ('integrity-check',1)")

    def test_repeat_is_exact_no_op(self):
        supplement.apply_supplement(self.db, self.prepared)
        changes, rows = self.db.total_changes, self.rows()
        result = supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual((result['added_rows'], result['identical_rows_retained']), (0, 1))
        self.assertEqual(self.db.total_changes, changes)
        self.assertEqual(self.rows(), rows)

    def test_conflicting_knowledge_is_never_overwritten(self):
        supplement.apply_supplement(self.db, self.prepared)
        self.db.execute("UPDATE cve_knowledge SET analysis='existing different record'")
        rows, changes = self.rows(), self.db.total_changes
        with self.assertRaisesRegex(ValueError, 'refusing overwrite'):
            supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual((self.rows(), self.db.total_changes), (rows, changes))

    def test_missing_vuln_fails_without_insert(self):
        self.db.execute('DELETE FROM vuln')
        with self.assertRaisesRegex(ValueError, 'existing vuln row'):
            supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual(self.rows(), [])

    def test_fts_failure_rolls_back_new_knowledge(self):
        self.db.execute('DROP TABLE knowledge_fts')
        with self.assertRaises(sqlite3.OperationalError):
            supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual(self.rows(), [])

    def test_caller_transaction_can_roll_back_row_and_fts(self):
        self.db.execute('BEGIN IMMEDIATE')
        supplement.apply_supplement(self.db, self.prepared)
        self.db.rollback()
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.db.execute(
            "SELECT rowid FROM knowledge_fts WHERE knowledge_fts MATCH 'KB5137282'").fetchall(), [])

    def test_full_builder_hook_reproduces_identical_record(self):
        # A limited build may omit this CVE in CSV, just like master-only CVEs.
        self.db.execute('DELETE FROM vuln')
        builder = build.Builder(Path('/tmp/opencode'), self.db, 1)
        builder.report['knowledge_missing_fields'] = dict.fromkeys(
            ('attack_vector', 'impact', 'remediation', 'references'), 0)
        result = builder.import_supplements()
        self.assertEqual(result['added_rows'], 1)
        self.assertEqual(self.rows()[0], tuple(self.prepared['record'][key] for key in supplement.COLUMNS))
        self.assertEqual(builder.report['inputs'], [])
        self.assertEqual(builder.report['supplemental_inputs'], [self.prepared['manifest']])
        self.assertEqual(builder.report['knowledge_missing_fields']['references'], 1)
        builder.fts()
        self.db.execute("INSERT INTO knowledge_fts(knowledge_fts,rank) VALUES ('integrity-check',1)")
        self.assertEqual(supplement.apply_supplement(
            self.db, self.prepared, require_vuln=False)['added_rows'], 0)

    def test_manifest_hashes_and_sanitization(self):
        raw = supplement.SOURCE_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self.prepared['manifest']['sha256'])
        self.assertEqual(hashlib.sha256(build.dump(self.prepared['record']).encode()).hexdigest(),
                         self.prepared['record_sha256'])
        source = json.loads(raw)
        self.assertEqual([x['file'] for x in source['provenance']],
                         ['README.md', 'nemesiis_universal.py', 'run_revshell.py'])
        for text in ('192.168.31.', 'WIN-7NLAPV8ONM5', 'user-attachments',
                     'def build_payload', 'def build_revshell_ps', 'New-NetFirewallRule',
                     'socket.create_connection', 'Net.Sockets.TcpClient'):
            self.assertNotIn(text, raw.decode())

    def test_full_row_comparison_detects_existing_knowledge_edits(self):
        baseline = sqlite3.connect(':memory:')
        self.addCleanup(baseline.close)
        baseline.executescript(Path(build.__file__).with_name('schema.sql').read_text())
        values = ('CVE-2024-1234', 'old knowledge', '{}', 'synthetic', 1, 13)
        for conn in (baseline, self.db):
            conn.execute('''INSERT INTO cve_knowledge
                (cve_id,analysis,conversation_json,source_file,source_line,completeness)
                VALUES (?,?,?,?,?,?)''', values)
        supplement.apply_supplement(self.db, self.prepared)
        self.assertEqual(compare_rows(baseline, self.db, 'cve_knowledge')['rows_compared'], 1)
        self.db.execute("UPDATE cve_knowledge SET analysis='unwanted edit' WHERE cve_id='CVE-2024-1234'")
        with self.assertRaisesRegex(ValueError, 'existing row changed'):
            compare_rows(baseline, self.db, 'cve_knowledge')

    def test_full_row_comparison_supports_without_rowid_shadow_tables(self):
        baseline = sqlite3.connect(':memory:')
        self.addCleanup(baseline.close)
        for conn in (baseline, self.db):
            conn.execute('CREATE TABLE key_fixture (k TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID')
            conn.execute("INSERT INTO key_fixture VALUES ('sample',X'0102')")
        result = compare_rows(baseline, self.db, 'key_fixture')
        self.assertEqual((result['rows_compared'], result['including_rowids']), (1, False))
        self.db.execute("UPDATE key_fixture SET value=X'0304'")
        with self.assertRaisesRegex(ValueError, 'existing row changed'):
            compare_rows(baseline, self.db, 'key_fixture')


if __name__ == '__main__':
    unittest.main()
