import { describe, expect, it } from 'vitest';
import { formatCsvCell, toCsv } from './csv';
import type { CsvColumn } from './csv';

describe('formatCsvCell', () => {
  it('passes through null and undefined as empty', () => {
    expect(formatCsvCell(null)).toBe('');
    expect(formatCsvCell(undefined)).toBe('');
  });

  it('neutralises formula injection for =, +, -, @ and a leading tab', () => {
    for (const dangerous of ['=1+1', '+SUM(A1)', '-2+3', '@cmd', '\tcmd']) {
      expect(formatCsvCell(dangerous)).toBe(`'${dangerous}`);
    }
  });

  it('prefixes a quote and quotes a value whose CR injection needs RFC-4180 quoting', () => {
    // The CR triggers both the injection prefix and the quote wrapping (it is a
    // line-break in the field), so the output is '"'\rcmd"'.
    expect(formatCsvCell('\rcmd')).toBe(`"'\rcmd"`);
  });

  it('also catches a formula hidden behind leading whitespace (OWASP bypass)', () => {
    expect(formatCsvCell(' =1+1')).toBe("' =1+1");
    expect(formatCsvCell('  +SUM(A1:A2)')).toBe("'  +SUM(A1:A2)");
    expect(formatCsvCell('\t=cmd')).toBe("'\t=cmd");
  });

  it('neutralises a value starting with a form feed', () => {
    expect(formatCsvCell('\f=cmd')).toBe("'\f=cmd");
  });

  it('quotes fields containing ; or " and doubles embedded quotes', () => {
    expect(formatCsvCell('a;b')).toBe('"a;b"');
    expect(formatCsvCell('he said "hi"')).toBe('"he said ""hi"""');
    expect(formatCsvCell('line1\nline2')).toBe('"line1\nline2"');
  });

  it('leaves a plain value untouched', () => {
    expect(formatCsvCell('APPROUVÉ')).toBe('APPROUVÉ');
    expect(formatCsvCell('mon-fichier.txt')).toBe('mon-fichier.txt');
  });
});

describe('toCsv', () => {
  interface Row {
    id: string;
    file: string;
    size: number;
  }
  const cols: CsvColumn<Row>[] = [
    { key: 'id', label: 'Demande' },
    { key: 'file', label: 'Fichier', getValue: (r) => `${r.file} (${r.size} o)` },
  ];

  it('prepends a UTF-8 BOM so Excel renders accents', () => {
    const out = toCsv([], cols);
    expect(out.charCodeAt(0)).toBe(0xfeff);
  });

  it('writes the header with the requested labels and uses the ; separator', () => {
    const out = toCsv([], cols);
    expect(out.slice(1)).toBe('Demande;Fichier');
  });

  it('renders a row and honours getValue over the raw key', () => {
    const out = toCsv([{ id: 'uuid-1', file: 'a.txt', size: 2048 }], cols);
    const lines = out.slice(1).split('\r\n');
    expect(lines[1]).toBe('uuid-1;a.txt (2048 o)');
  });

  it('neutralises injection in user-supplied data via the shared cell formatter', () => {
    const inj: CsvColumn<Row>[] = [{ key: 'file', label: 'Fichier' }];
    const out = toCsv([{ id: 'x', file: '=cmd', size: 0 }], inj);
    expect(out.slice(1)).toBe('Fichier\r\n\'=cmd');
  });

  it('ends rows with CRLF as RFC-4180 requires', () => {
    const out = toCsv([{ id: 'a', file: 'f', size: 1 }], cols);
    expect(out.slice(1)).toBe('Demande;Fichier\r\na;f (1 o)');
  });

  it('prepends a truncation notice comment when options.truncated is true (AC4)', () => {
    const out = toCsv([{ id: 'a', file: 'f', size: 1 }], cols, { truncated: true });
    expect(out.slice(1)).toContain('# Historique tronqué : 1 cas affichés\r\nDemande;Fichier\r\na;f (1 o)');
  });
});
