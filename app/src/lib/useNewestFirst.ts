import { useLayoutEffect, useRef, useState, type RefObject, type UIEvent } from 'react';

// Rows already arrive in display order. Track a row, not the list's height:
// a capped stream can prepend records without growing, and groups can move.
export function useNewestFirst<T extends { seq: number }>(
  list: RefObject<HTMLDivElement | null>,
  rows: readonly T[],
  rowHeight: number,
  filter: string,
  keyOf: (row: T) => string | number = (row) => row.seq,
) {
  const previous = useRef({ rows, filter });
  const top = useRef(0);
  const [following, setFollowing] = useState(true);

  const onScroll = (event: UIEvent<HTMLDivElement>) => {
    top.current = event.currentTarget.scrollTop;
    setFollowing(top.current < 24);
  };
  const backToLatest = () => {
    if (list.current) list.current.scrollTop = 0;
    top.current = 0;
    setFollowing(true);
  };

  useLayoutEffect(() => {
    const old = previous.current;
    if (old.rows === rows && old.filter === filter) return;
    previous.current = { rows, filter };
    const el = list.current;
    if (!el) return;
    if (filter !== old.filter || !old.rows.length || !rows.length) {
      backToLatest();
      return;
    }
    if (top.current < 24) {
      if (keyOf(old.rows[0]) !== keyOf(rows[0])) backToLatest();
      return;
    }

    const index = Math.floor(top.current / rowHeight);
    // If the visible connection was promoted to the front, anchor its neighbour instead.
    for (let i = index; i <= index + 1 && i < old.rows.length; i++) {
      const key = keyOf(old.rows[i]);
      if (rows[i] && keyOf(rows[i]) === key) break;
      const next = rows.findIndex((row) => keyOf(row) === key);
      if (next < i) continue;
      // Use the saved position so native scroll anchoring isn't counted twice.
      el.scrollTop = top.current + (next - i) * rowHeight;
      top.current = el.scrollTop;
      break;
    }
  });

  return { onScroll, following, backToLatest };
}
