"""Import curated prose with pinned, read-only Markdown evidence (no tool code)."""

import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


TEXT_FIELDS = ('title', 'mechanism_summary', 'edr_evasion', 'prerequisites',
               'example', 'limitations', 'mapping_evidence')
EVIDENCE_FIELDS = set(TEXT_FIELDS) - {'title'} | {'modes'}


def fingerprint(path, kind, name=None):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    stat = path.stat()
    return {'kind': kind, 'file': name or str(path), 'bytes': stat.st_size,
            'sha256': digest}


def extension_ddl():
    """Use the same DDL for a fresh build and a copied core-v1 database."""
    schema = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
    return schema.split('-- BEGIN technique_notes extension v1', 1)[1].split('\n', 1)[1].split(
        '-- END technique_notes extension v1', 1)[0]


def prose(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'technique note requires nonempty prose: {field}')
    if re.search(r'```|(?m:^\s*#\s*(?:include|pragma)\b)|PhantomCtx\.exe\s+-', value):
        raise ValueError(f'technique note contains code or an execution command: {field}')


class Supplement:
    def __init__(self, path, source_root):
        self.path = path.resolve()
        self.source_root = source_root.resolve()
        self.inputs = [fingerprint(self.path, 'curated-technique-notes')]
        document = json.loads(self.path.read_text(encoding='utf-8'))
        if document.get('format_version') != 1:
            raise ValueError('unsupported technique note format_version')
        self.notes = document.get('notes')
        if not isinstance(self.notes, list) or not self.notes:
            raise ValueError('technique supplement requires a nonempty notes array')
        self.documents = {}
        seen = set()
        for note in self.notes:
            tid = note.get('technique_id')
            if not isinstance(tid, str) or not re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?', tid):
                raise ValueError(f'invalid technique ID: {tid!r}')
            if tid in seen:
                raise ValueError(f'duplicate technique note: {tid}')
            seen.add(tid)
            for field in TEXT_FIELDS:
                prose(note.get(field), field)
            modes = note.get('modes')
            if not isinstance(modes, list) or not modes:
                raise ValueError('technique modes must be a nonempty array')
            mode_names = set()
            for mode in modes:
                if not isinstance(mode, dict):
                    raise ValueError('invalid technique mode')
                for field in ('name', 'summary'):
                    prose(mode.get(field), f'modes.{field}')
                if type(mode.get('recommended')) is not bool or mode['name'] in mode_names:
                    raise ValueError('mode names must be unique and recommended must be boolean')
                mode_names.add(mode['name'])
            sources = note.get('sources')
            if not isinstance(sources, list) or not sources:
                raise ValueError('technique sources must be a nonempty array')
            note_documents = {}
            for source in sources:
                name = source.get('file', '')
                relative = Path(name)
                target = (self.source_root / relative).resolve()
                if (relative.is_absolute() or not name or relative.suffix.lower() != '.md'
                        or not target.is_relative_to(self.source_root)):
                    raise ValueError('technique evidence must be Markdown inside source root')
                actual = fingerprint(target, 'upstream-method-reference', name)
                if (source.get('sha256'), source.get('bytes')) != (actual['sha256'], actual['bytes']):
                    raise ValueError(f'technique source hash/size mismatch: {name}')
                text = target.read_text(encoding='utf-8')
                urls = source.get('urls')
                if not isinstance(urls, list) or not urls:
                    raise ValueError('source URLs must be a nonempty array')
                for url in urls:
                    if not isinstance(url, str):
                        raise ValueError('invalid source URL')
                    parsed = urlsplit(url)
                    if parsed.scheme not in ('http', 'https') or not parsed.netloc or url not in text:
                        raise ValueError(f'URL is not present in the pinned source: {url}')
                note_documents[name] = text.splitlines()
                previous = self.documents.get(name)
                if previous and previous != actual:
                    raise ValueError(f'conflicting technique source: {name}')
                if previous is None:
                    self.documents[name] = actual
                    self.inputs.append(actual)
            fields = note.get('field_evidence')
            if not isinstance(fields, dict) or set(fields) != EVIDENCE_FIELDS:
                raise ValueError('each technique field must have explicit source evidence')
            for field, spans in fields.items():
                if not isinstance(spans, list) or not spans:
                    raise ValueError(f'missing evidence for {field}')
                for span in spans:
                    lines = note_documents.get(span.get('source'))
                    start, end = span.get('line_start'), span.get('line_end')
                    if (lines is None or type(start) is not int or type(end) is not int
                            or not 1 <= start <= end <= len(lines)):
                        raise ValueError(f'invalid evidence range for {field}')
                    section = span.get('section')
                    headings = [i for i, line in enumerate(lines, 1)
                                if isinstance(section, str)
                                and re.fullmatch(r'#{1,6}\s+' + re.escape(section), line)]
                    if not headings or not any(i <= start for i in headings):
                        raise ValueError(f'unknown source heading for {field}: {section}')
                    span['excerpt_sha256'] = hashlib.sha256(
                        ('\n'.join(lines[start - 1:end]) + '\n').encode()).hexdigest()

    def verify_unchanged(self):
        for expected in self.inputs:
            path = self.path if expected['kind'] == 'curated-technique-notes' else self.source_root / expected['file']
            if fingerprint(path, expected['kind'], expected['file']) != expected:
                raise ValueError('technique input changed during build: ' + expected['file'])

    def insert(self, conn):
        # Validate every foreign key before inserting any row, even if a caller
        # forgot to turn on SQLite's connection-local foreign_keys setting.
        for note in self.notes:
            if not conn.execute('SELECT 1 FROM mitre_technique WHERE id=?',
                                (note['technique_id'],)).fetchone():
                raise ValueError('unknown MITRE technique: ' + note['technique_id'])
        dump = lambda obj: json.dumps(obj, ensure_ascii=False, separators=(',', ':'), sort_keys=True)
        for record, note in enumerate(self.notes, 1):
            conn.execute('''INSERT INTO technique_notes
                (technique_id,title,mechanism_summary,edr_evasion,modes_json,
                 prerequisites,example,limitations,mapping_evidence,sources_json,
                 field_evidence_json,source_file,source_record)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                         (note['technique_id'], note['title'], note['mechanism_summary'],
                          note['edr_evasion'], dump(note['modes']), note['prerequisites'],
                          note['example'], note['limitations'], note['mapping_evidence'],
                          dump(note['sources']), dump(note['field_evidence']), str(self.path), record))
        self.verify_unchanged()
        return {'input_rows': len(self.notes), 'retained_rows': len(self.notes),
                'duplicate_rows_discarded': 0}
