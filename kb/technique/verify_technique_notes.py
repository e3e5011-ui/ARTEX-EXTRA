#!/usr/bin/env python3
"""Read-only independent checks for curated notes and unchanged core DB data."""

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import time


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def table_digest(conn, table):
    """Frame SQLite values by type/length in rowid or WITHOUT ROWID PK order."""
    quoted = '"' + table.replace('"', '""') + '"'
    sql = conn.execute('SELECT sql FROM sqlite_master WHERE name=?', (table,)).fetchone()[0]
    if 'WITHOUT ROWID' in sql.upper():
        columns = conn.execute(f'PRAGMA table_info({quoted})').fetchall()
        keys = [row[1] for row in sorted(columns, key=lambda row: row[5]) if row[5]]
        order = ','.join('"' + name.replace('"', '""') + '"' for name in keys)
    else:
        order = 'rowid'
    checksum = hashlib.sha256()
    count = 0
    for row in conn.execute(f'SELECT * FROM {quoted} ORDER BY {order}'):
        count += 1
        checksum.update(b'R' + struct.pack('>I', len(row)))
        for value in row:
            if value is None:
                checksum.update(b'N')
                continue
            if isinstance(value, str):
                tag, raw = b'T', value.encode('utf-8')
            elif isinstance(value, bytes):
                tag, raw = b'B', value
            elif isinstance(value, int):
                tag, raw = b'I', str(value).encode('ascii')
            else:
                tag, raw = b'F', struct.pack('>d', value)
            checksum.update(tag + struct.pack('>Q', len(raw)))
            checksum.update(raw)
    return {'rows': count, 'sha256': checksum.hexdigest()}


def readonly(path):
    conn = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    conn.execute('PRAGMA query_only=ON')
    return conn


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--supplement', type=Path, default=Path(__file__).with_name('supplements') / 'phantomctx.json')
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--base-database', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    artifacts = [args.database, args.supplement] + ([args.base_database] if args.base_database else [])
    if (args.report.resolve().is_relative_to(args.source_root.resolve())
            or args.report.resolve() in [path.resolve() for path in artifacts]):
        parser.error('report must not overwrite an input')
    start = time.perf_counter()
    report = {'database': str(args.database.resolve()), 'checks': {}, 'source_checks': [],
              'core_data_comparison': None, 'full_database_integrity_repeated': False}
    document = json.loads(args.supplement.read_text())
    conn = readonly(args.database)
    conn.row_factory = sqlite3.Row
    checks = report['checks']
    assert conn.execute("PRAGMA integrity_check('technique_notes')").fetchall()[0][0] == 'ok'
    assert not conn.execute("PRAGMA foreign_key_check('technique_notes')").fetchall()
    checks['technique_table_integrity'] = 'ok'
    checks['technique_foreign_key_violations'] = 0
    assert conn.execute('SELECT count(*) FROM technique_notes').fetchone()[0] == len(document['notes'])
    scalar_fields = ('title', 'mechanism_summary', 'edr_evasion', 'prerequisites',
                     'example', 'limitations', 'mapping_evidence')
    for record, expected in enumerate(document['notes'], 1):
        row = conn.execute('SELECT * FROM technique_notes WHERE technique_id=?',
                           (expected['technique_id'],)).fetchone()
        assert row is not None
        assert all(row[field] == expected[field] for field in scalar_fields)
        assert json.loads(row['modes_json']) == expected['modes']
        assert json.loads(row['sources_json']) == expected['sources']
        assert row['source_file'] == str(args.supplement.resolve()) and row['source_record'] == record
        assert conn.execute('SELECT 1 FROM mitre_technique WHERE id=?', (row['technique_id'],)).fetchone()
        evidence = json.loads(row['field_evidence_json'])
        assert set(evidence) == set(expected['field_evidence'])
        for field, spans in expected['field_evidence'].items():
            assert len(evidence[field]) == len(spans)
            for index, span in enumerate(spans):
                path = args.source_root / span['source']
                lines = path.read_text().splitlines()
                excerpt = '\n'.join(lines[span['line_start'] - 1:span['line_end']]) + '\n'
                actual = evidence[field][index]
                assert actual == {**span, 'excerpt_sha256': hashlib.sha256(excerpt.encode()).hexdigest()}
        for source in expected['sources']:
            path = args.source_root / source['file']
            assert path.stat().st_size == source['bytes'] and digest(path) == source['sha256']
            assert all(url in path.read_text() for url in source['urls'])
            report['source_checks'].append({'file': source['file'], 'sha256': source['sha256'],
                                            'hash_matches': True, 'reference_urls_present': True})
    checks['all_note_fields_equal_curated_input'] = True
    checks['all_field_spans_and_digests_match_readme'] = True
    checks['notes'] = len(document['notes'])
    if args.base_database:
        base = readonly(args.base_database)
        original_schema = base.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name').fetchall()
        current_schema = [tuple(row) for row in conn.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE tbl_name<>'technique_notes' ORDER BY type,name")]
        assert current_schema == original_schema
        comparisons = {}
        # Virtual FTS tables expose duplicate external content; compare their
        # physical shadow tables instead, alongside every ordinary core table.
        for kind, name, table, sql in original_schema:
            if kind != 'table' or name == 'metadata' or sql.upper().startswith('CREATE VIRTUAL TABLE'):
                continue
            expected = table_digest(base, name)
            actual = table_digest(conn, name)
            assert actual == expected, f'core table changed: {name}'
            comparisons[name] = actual
            print(json.dumps({'core_table_unchanged': name, **actual}), flush=True)
        old_metadata = dict(base.execute('SELECT key,value FROM metadata'))
        new_metadata = dict(conn.execute('SELECT key,value FROM metadata'))
        assert all(new_metadata.get(key) == value for key, value in old_metadata.items())
        assert set(new_metadata) - set(old_metadata) == {'technique_notes_schema_version', 'technique_notes_report'}
        report['core_data_comparison'] = comparisons
        checks['core_schema_and_all_original_table_values_unchanged'] = True
        checks['original_metadata_values_unchanged'] = True
        raw = old_metadata.get('build_report')
        if raw:
            original = json.loads(raw)
            report['original_input_count'] = len(original['inputs'])
            report['inherited_evidence_gaps'] = original.get('evidence_gaps', [])
        report['base_sha256'] = digest(args.base_database)
        embedded = json.loads(new_metadata['technique_notes_report'])
        assert report['base_sha256'] == embedded['base_database']['sha256']
        checks['base_hash_matches_copy_time'] = True
        base.close()
    else:
        embedded = json.loads(conn.execute("SELECT value FROM metadata WHERE key='build_report'").fetchone()[0])
        assert conn.execute('PRAGMA integrity_check').fetchall()[0][0] == 'ok'
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()
        checks['synthetic_full_integrity'] = 'ok'
        report['full_database_integrity_repeated'] = True
        report['original_input_count'] = len(embedded['inputs'])
    expected_inputs = [{'file': str(args.supplement.resolve()), 'sha256': digest(args.supplement)}]
    expected_inputs += [{'file': source['file'], 'sha256': source['sha256']}
                        for note in document['notes'] for source in note['sources']]
    actual_inputs = [{'file': item['file'], 'sha256': item['sha256']}
                     for item in embedded['supplemental_inputs']]
    assert actual_inputs == expected_inputs
    checks['separate_supplemental_manifest'] = True
    conn.close()
    report.update({'passed': True, 'seconds': round(time.perf_counter() - start, 6),
                   'database_sha256': digest(args.database), 'database_bytes': args.database.stat().st_size})
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'passed': True, 'report': str(args.report), 'seconds': report['seconds']}), flush=True)


if __name__ == '__main__':
    main()
