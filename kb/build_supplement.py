#!/usr/bin/env python3
"""Add the one reviewed knowledge supplement to a DB copy, without a rebuild."""

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3

from build_vulndb import dump, extract_fields

CVE_ID = 'CVE-2026-142748'
SOURCE_FILE = 'kb/supplements/CVE-2026-142748.json'
REPOSITORY = Path(__file__).resolve().parent.parent
SOURCE_PATH = REPOSITORY / SOURCE_FILE
COLUMNS = ('cve_id', 'analysis', 'attack_vector', 'impact', 'remediation',
           'references', 'conversation_json', 'source_file', 'source_line',
           'completeness', 'field_evidence_json')
SELECT_ROW = 'SELECT ' + ','.join('"' + key + '"' for key in COLUMNS) + ' FROM cve_knowledge WHERE cve_id=?'


def load_supplement(path=SOURCE_PATH):
    """Read text only. Provenance scripts are never opened by the importer."""
    raw = Path(path).read_bytes()
    source = json.loads(raw)
    if source.get('schema_version') != 1 or source.get('cve_id') != CVE_ID:
        raise ValueError('only the reviewed CVE-2026-142748 supplement is accepted')
    headings = ('Root Cause', 'Attack Vector', 'Impact', 'Remediation',
                'Method Summary', 'Evidence Scope')
    if tuple(section['heading'] for section in source['sections']) != headings:
        raise ValueError('unexpected supplement sections')
    if any(not isinstance(section['text'], str) or not section['text'].strip()
           for section in source['sections']):
        raise ValueError('empty supplement section')
    # Reject the known laboratory identifiers even in metadata, not only prose.
    if any(token in raw.decode('utf-8') for token in (
            '192.168.31.150', '192.168.31.1', 'WIN-7NLAPV8ONM5',
            'github.com/user-attachments', '<img', '```')):
        raise ValueError('unsanitized laboratory material or code block')
    analysis = '\n\n'.join('### ' + item['heading'] + '\n' + item['text']
                           for item in source['sections'])
    conversation = {
        'cve_id': CVE_ID,
        'conversations': [{'from': 'human', 'value': source['instruction']},
                          {'from': 'gpt', 'value': analysis}],
        'metadata': {'source_kind': 'reviewed-text-supplement',
                     'provenance': source['provenance'],
                     'evidence_gaps': source['evidence_gaps']},
    }
    fields = extract_fields(conversation, analysis)
    record = dict(zip(COLUMNS, (
        CVE_ID, analysis, fields['attack_vector'], fields['impact'],
        fields['remediation'], dump(fields['references']), dump(conversation),
        SOURCE_FILE, 1, len(analysis), dump(fields['evidence']))))
    return {'record': record,
            'record_sha256': hashlib.sha256(dump(record).encode('utf-8')).hexdigest(),
            'manifest': {'file': SOURCE_FILE, 'bytes': len(raw),
                         'sha256': hashlib.sha256(raw).hexdigest(), 'records': 1},
            'evidence_gaps': source['evidence_gaps']}


def apply_supplement(conn, prepared, *, update_fts=True, require_vuln=True):
    """Insert one row and its FTS document atomically; never overwrite a row."""
    if conn.execute('PRAGMA user_version').fetchone()[0] != 1:
        raise ValueError('expected schema version 1')
    record = prepared['record']
    if record['cve_id'] != CVE_ID:
        raise ValueError('supplement cannot change another CVE')
    values = tuple(record[key] for key in COLUMNS)
    conn.execute('SAVEPOINT knowledge_supplement')
    try:
        if require_vuln and not conn.execute(
                'SELECT 1 FROM vuln WHERE cve_id=?', (CVE_ID,)).fetchone():
            raise ValueError('incremental supplement requires the existing vuln row')
        existing = conn.execute(SELECT_ROW, (CVE_ID,)).fetchone()
        if existing is not None and tuple(existing) != values:
            raise ValueError('knowledge already exists with different content; refusing overwrite')
        added = existing is None
        if added:
            cursor = conn.execute('INSERT INTO cve_knowledge (' +
                                  ','.join('"' + key + '"' for key in COLUMNS) +
                                  ') VALUES (' + ','.join('?' for _ in COLUMNS) + ')', values)
            if update_fts:
                conn.execute('INSERT INTO knowledge_fts(rowid,analysis) VALUES (?,?)',
                             (cursor.lastrowid, record['analysis']))
        if update_fts:
            hit = conn.execute('''SELECT k.cve_id FROM knowledge_fts
                JOIN cve_knowledge k ON k.rowid=knowledge_fts.rowid
                WHERE knowledge_fts MATCH '"KB5137282"' AND k.cve_id=?''',
                               (CVE_ID,)).fetchall()
            if hit != [(CVE_ID,)]:
                raise ValueError('supplement FTS document is missing or inconsistent')
        conn.execute('RELEASE knowledge_supplement')
    except BaseException:
        conn.execute('ROLLBACK TO knowledge_supplement')
        conn.execute('RELEASE knowledge_supplement')
        raise
    return {'input_rows': 1, 'added_rows': int(added),
            'identical_rows_retained': int(not added),
            'record_sha256': prepared['record_sha256'],
            'source_file': SOURCE_FILE, 'fts': 'single-document insert' if update_fts else 'deferred to full builder'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, required=True, help='Existing disposable DB copy')
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    database, report = args.database.resolve(), args.report.resolve()
    protected = {REPOSITORY / 'kb/vulndb.db', REPOSITORY / 'kb/vulndb.db.bak-supp', SOURCE_PATH}
    if database in protected or any(path.exists() and database.exists() and
                                   database.samefile(path) for path in protected):
        parser.error('incremental import must target a DB copy, not the final DB or backup')
    if report in protected or report == database or report.exists():
        parser.error('report must be a new file, separate from the database and protected inputs')
    if not database.is_file():
        parser.error('database copy must already exist')
    prepared = load_supplement()
    conn = sqlite3.connect(database.as_uri() + '?mode=rw')
    try:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA synchronous=FULL')
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            before = {name: conn.execute('SELECT count(*) FROM ' + name).fetchone()[0]
                      for name in ('vuln', 'cve_knowledge')}
            result = apply_supplement(conn, prepared)
            after = {name: conn.execute('SELECT count(*) FROM ' + name).fetchone()[0]
                     for name in before}
            if after != {**before, 'cve_knowledge': before['cve_knowledge'] + result['added_rows']}:
                raise ValueError('unexpected table count delta')
    finally:
        conn.close()
    result.update({'database': str(database), 'before': before, 'after': after,
                   'supplemental_inputs': [prepared['manifest']],
                   'evidence_gaps': prepared['evidence_gaps'],
                   'metadata_policy': 'original build_report retained unchanged; this delta report is separate'})
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(dump(result))


if __name__ == '__main__':
    main()
