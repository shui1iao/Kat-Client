// Style only display values, never the strings used for tooltips, copying or sorting.
// A policy weight can appear on either side of “ms”; preserve the original order.
export function metric(text: string) {
  const match = / (ms|[KMGTP]?B(?:\/s)?)(?= |$)/.exec(text);
  if (!match) return text;
  return (
    <span className="metric-value">
      {text.slice(0, match.index)}{' '}
      <span className="metric-unit">{match[1]}</span>
      {text.slice(match.index + match[0].length)}
    </span>
  );
}
