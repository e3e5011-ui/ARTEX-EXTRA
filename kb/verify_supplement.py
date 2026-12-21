#!/usr/bin/env python3
"""Read-only, full old-row comparison for the single knowledge supplement."""
import argparse
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import sqlite3
import struct
import time

from build_supplement import CVE_ID, COLUMNS, SELECT_ROW, load_supplement
from build_vulndb import dump


def digest_file(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def hash_row(digest, row):
    # Typed, length-delimited values also cover SQLite's BLOB FTS shadow tables.
    digest.update(b'R')
    for value in row:
        if value is None:
            tag, raw = b'N', b''
        elif isinstance(value, bytes):
            tag, raw = b'B', value
        elif isinstance(value, str):
            tag, raw = b'S', value.encode('utf-8')
        elif isinstance(value, float):
            tag, raw = b'F', struct.pack('>d', value)
        else:
            tag, raw = b'I', str(value).encode('ascii')
        digest.update(tag + len(raw).to_bytes(8, 'big'))
        digest.update(raw)


def compare_rows(before, after, table):
    quoted = '"' + table.replace('"', '""') + '"'
    columns = list(before.execute('PRAGMA table_info(' + quoted + ')'))
    # FTS config/idx shadow tables are WITHOUT ROWID and use declared keys.
    has_rowid = not any(row[1] == table and row[4]
                        for row in before.execute('PRAGMA table_list'))
    order = 'rowid' if has_rowid else ','.join(
        '"' + row[1].replace('"', '""') + '"'
        for row in sorted((column for column in columns if column[5]), key=lambda item: item[5]))
    if not order:
        raise ValueError('table has neither rowid nor primary key: ' + table)
    query = 'SELECT ' + ('rowid,*' if has_rowid else '*') + ' FROM ' + quoted
    is_knowledge = table == 'cve_knowledge'
    old = before.execute(query + ' ORDER BY ' + order)
    new = after.execute(query + (' WHERE cve_id<>?' if is_knowledge else '') +
                        ' ORDER BY ' + order, (CVE_ID,) if is_knowledge else ())
    digest, count = hashlib.sha256(), 0
    sentinel = object()
    for old_row, new_row in zip_longest(old, new, fillvalue=sentinel):
        if old_row is sentinel or new_row is sentinel or old_row != new_row:
            raise ValueError(f'existing row changed in {table} at row {count + 1}')
        hash_row(digest, old_row)
        count += 1
    return {'table': table, 'rows_compared': count, 'including_rowids': has_rowid,
            'ordered_by': order,
            'identical': True, 'typed_row_stream_sha256': digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--row-export', type=Path, required=True)
    args = parser.parse_args()
    baseline, database = args.baseline.resolve(), args.database.resolve()
    for output in (args.report.resolve(), args.row_export.resolve()):
        if output in (baseline, database) or output.exists():
            parser.error('verification outputs must be new files, separate from both databases')
    if args.report.resolve() == args.row_export.resolve():
        parser.error('report and row export must differ')
    expected_baseline = '75e5be7e60c8ada1997e3966516108788b1ac104142bbe2be6207ad39292d65d'
    start = time.perf_counter()
    baseline_hash = digest_file(baseline)
    if baseline_hash != expected_baseline:
        raise ValueError('baseline is not the previously accepted DB')
    before = sqlite3.connect(baseline.as_uri() + '?mode=ro')
    after = sqlite3.connect(database.as_uri() + '?mode=ro')
    try:
        for conn in (before, after):
            conn.execute('PRAGMA query_only=ON')
            conn.execute('BEGIN')
        if before.execute(SELECT_ROW, (CVE_ID,)).fetchone() is not None:
            raise ValueError('baseline already contains target knowledge')
        schema_query = 'SELECT type,name,tbl_name,rootpage,sql FROM sqlite_master ORDER BY type,name'
        if before.execute(schema_query).fetchall() != after.execute(schema_query).fetchall():
            raise ValueError('schema changed')
        tables = [row[0] for row in before.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'knowledge_fts%' ORDER BY name")]
        comparisons = []
        for table in tables:
            result = compare_rows(before, after, table)
            comparisons.append(result)
            print(dump(result), flush=True)
        counts_before = {table: before.execute('SELECT count(*) FROM "'+table+'"').fetchone()[0]
                         for table in tables}
        counts_after = {table: after.execute('SELECT count(*) FROM "'+table+'"').fetchone()[0]
                        for table in tables}
        expected_counts = {**counts_before, 'cve_knowledge': counts_before['cve_knowledge'] + 1}
        if counts_after != expected_counts:
            raise ValueError('counts changed outside the one knowledge row')
        prepared = load_supplement()
        row = after.execute(SELECT_ROW, (CVE_ID,)).fetchone()
        record = dict(zip(COLUMNS, row))
        if record != prepared['record']:
            raise ValueError('direct SQLite row differs from reviewed supplement')
        new_record_hash = hashlib.sha256(dump(record).encode('utf-8')).hexdigest()
        fts_checks = {}
        for token in ('KB5137282', 'LegacyNormalizePath', 'KNOWN_WINSXS'):
            hits = after.execute('''SELECT k.cve_id FROM knowledge_fts
                JOIN cve_knowledge k ON k.rowid=knowledge_fts.rowid
                WHERE knowledge_fts MATCH ? AND k.cve_id=?''', ('"'+token+'"', CVE_ID)).fetchall()
            if hits != [(CVE_ID,)]:
                raise ValueError('new FTS document missing token ' + token)
            fts_checks[token] = True
        result = {'baseline': str(baseline), 'baseline_sha256': baseline_hash,
                  'database': str(database), 'database_bytes': database.stat().st_size,
                  'schema_unchanged_including_rootpages': True,
                  'comparisons': comparisons, 'before': counts_before, 'after': counts_after,
                  'record_sha256': new_record_hash,
                  'analysis_sha256': hashlib.sha256(record['analysis'].encode()).hexdigest(),
                  'supplemental_inputs': [prepared['manifest']],
                  'direct_sqlite_row_matches_reviewed_source': True, 'knowledge_fts_checks': fts_checks,
                  'integrity_scope': 'Baseline full integrity was accepted at the pinned hash. All existing non-knowledge-FTS rows, rowids, schema, sqlite_stat1 and complete vuln_fts shadow tables are compared. This does not repeat PRAGMA integrity_check or a whole knowledge_fts integrity scan.',
                  'knowledge_fts_scope': 'Only the new document is checked here; insertion is a single SQLite FTS operation in the knowledge-row transaction.',
                  'evidence_gaps': prepared['evidence_gaps']}
        args.row_export.parent.mkdir(parents=True, exist_ok=True)
        args.row_export.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    finally:
        before.close()
        after.close()
    result['database_sha256'] = digest_file(database)
    result['verification_seconds'] = round(time.perf_counter() - start, 6)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(dump({'complete': True, 'report': str(args.report), 'record_sha256': new_record_hash,
                'database_sha256': result['database_sha256'], 'seconds': result['verification_seconds']}), flush=True)


if __name__ == '__main__':
    main()
