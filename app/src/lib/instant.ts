// Go trims trailing zeroes in RFC3339Nano. Parse the offset at whole-second
// precision and keep the fraction separate: epoch nanoseconds would lose bits.
export function parseInstant(value: string) {
  const match = /^(\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/i.exec(value);
  if (!match) return null;
  const [, whole, fraction = '', zone] = match;
  const ms = Date.parse(whole + zone);
  // Date.parse can silently carry an impossible day into the next month.
  const day = Number(whole.slice(8, 10));
  if (!Number.isFinite(ms) || (day > 28 && new Date(whole + 'Z').getUTCDate() !== day)) return null;
  return { ms, nanos: Number(fraction.padEnd(9, '0')) };
}
