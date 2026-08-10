/**
 * CSV export utility for the operator console (Story 7.3).
 * Formats data as UTF-8 BOM encoded CSV matching French Excel conventions (; delimiter).
 */

export interface CsvColumn<T> {
  /**
   * Direct row field to read, used only when `getValue` is absent. Typed
   * `keyof T` so a typo'd field name is a compile error rather than a silent
   * empty cell; computed columns must carry `getValue` instead of a fake key.
   */
  key?: keyof T & string;
  label: string;
  getValue?: (row: T) => string;
}

/**
 * Sanitizes a single cell value for CSV output:
 * - Neutralizes CSV formula injection by prefixing '=', '+', '-', '@', tab, CR,
 *   or FF with a single quote, even when padded with leading whitespace (OWASP).
 * - Escapes embedded quotes by doubling them ("" ).
 * - Wraps fields in quotes if they contain ';', '"', newline, or CR.
 */
export function formatCsvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  let str = String(value);

  // Neutralize CSV formula injection. A value is dangerous if it begins with a
  // tab/CR/FF outright (Excel treats those as formula-start whitespace), or if,
  // after any leading spaces/tabs, it begins with = + - @ \r \f (OWASP, so a
  // "  =1+1" padding attempt is still caught).
  if (/^[\t\r\f]/.test(str) || /^[ \t]*[=+\-@\r\f]/.test(str)) {
    str = `'${str}`;
  }

  // Determine if quoting is required
  const needsQuoting = /[;"\n\r]/.test(str);
  if (needsQuoting) {
    str = `"${str.replace(/"/g, '""')}"`;
  }

  return str;
}

export interface ToCsvOptions {
  truncated?: boolean;
}

/**
 * Converts an array of objects into a CSV string with a UTF-8 BOM prefix.
 * Optional options.truncated prepends an explicit truncation note line before the header (AC4).
 */
export function toCsv<T>(
  rows: T[],
  columns: CsvColumn<T>[],
  options?: ToCsvOptions
): string {
  const headerRow = columns.map((col) => formatCsvCell(col.label)).join(';');
  const dataRows = rows.map((row) =>
    columns
      .map((col) => {
        const rawVal = col.getValue
          ? col.getValue(row)
          : col.key != null
            ? row[col.key]
            : '';
        return formatCsvCell(rawVal);
      })
      .join(';')
  );

  let prefix = '\uFEFF';
  if (options?.truncated) {
    prefix += `# Historique tronqué : ${rows.length} cas affichés\r\n`;
  }

  // '\uFEFF' is the UTF-8 Byte Order Mark (BOM) required for Excel to recognize UTF-8 accents
  return prefix + [headerRow, ...dataRows].join('\r\n');
}

/**
 * Formats a timestamped CSV file name using local client time in YYYYMMDD-HHmmss format.
 * Example: audit-transferts-20260804-095710.csv
 */
export function formatAuditCsvFilename(date: Date = new Date()): string {
  const pad = (n: number) => n.toString().padStart(2, '0');
  const yyyy = date.getFullYear();
  const mm = pad(date.getMonth() + 1);
  const dd = pad(date.getDate());
  const hh = pad(date.getHours());
  const min = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return `audit-transferts-${yyyy}${mm}${dd}-${hh}${min}${ss}.csv`;
}

/**
 * Triggers a browser file download of the given CSV content using a temporary Blob URL.
 */
export function downloadCsv(filename: string, csvContent: string): void {
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  // Revoking immediately after click() can cancel the download in some
  // browsers (documented Firefox race); defer it long enough for the fetch to
  // have been triggered.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
