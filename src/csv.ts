/**
 * Escapes CSV values to prevent formula injection attacks.
 *
 * Guards against =, +, -, @ prefixes that would trigger formulas in Excel,
 * LibreOffice, and Google Sheets when the CSV is opened. Also properly handles
 * embedded quotes, commas, and newlines per RFC 4180.
 *
 * @param value - The value to escape (can be any type)
 * @returns A properly escaped CSV field wrapped in quotes
 */
export function escapeCsvValue(value: unknown): string {
  const str = String(value ?? '');

  // Neutralize formula injection: if the value starts with a formula prefix,
  // prepend a single quote (apostrophe). Most spreadsheets treat this as text.
  // This must happen before quote escaping since the quote is part of the final output.
  const neutralized =
    str.length > 0 && /^[=+\-@]/.test(str) ? '\'' + str : str;

  // Escape double quotes by doubling them (RFC 4180) and wrap in quotes.
  // This handles newlines and commas correctly per the CSV spec.
  return '"' + neutralized.replace(/"/g, '""') + '"';
}
