import { useEffectEvent, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { chartTipPosition } from './tipPosition';

export interface TipAnchor { target: Element; x?: number; y?: number }

export function ChartTip({ anchor, title, children }: { anchor: TipAnchor | null; title: ReactNode; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [position, setPosition] = useState({ left: 0, top: 0 });
  const card = anchor?.target.closest<HTMLElement>('.card');
  const place = useEffectEvent(() => {
    const tip = ref.current;
    if (!card || !anchor || !tip) return;
    const r = card.getBoundingClientRect();
    const s = getComputedStyle(card);
    const bounds = {
      left: parseFloat(s.paddingLeft), top: parseFloat(s.paddingTop),
      right: r.width - parseFloat(s.paddingRight), bottom: r.height - parseFloat(s.paddingBottom),
    };
    const maxWidth = Math.max(0, bounds.right - bounds.left) + 'px';
    if (tip.style.maxWidth !== maxWidth) tip.style.maxWidth = maxWidth;
    let point;
    if (anchor.x === undefined) {
      const target = anchor.target.getBoundingClientRect();
      point = { x: target.left - r.left, y: target.top - r.top, top: target.top - r.top, width: target.width };
    } else {
      point = { x: anchor.x - r.left, y: anchor.y! - r.top };
    }
    const next = chartTipPosition(point, { w: tip.offsetWidth, h: tip.offsetHeight }, bounds);
    setPosition((prev) => prev.left === next.left && prev.top === next.top ? prev : next);
  });
  useLayoutEffect(() => { place(); }, [anchor, card, title, children]);
  useLayoutEffect(() => {
    if (!card) return;
    window.addEventListener('resize', place);
    return () => window.removeEventListener('resize', place);
  }, [card]);
  return card && anchor ? createPortal(
    <div ref={ref} className="tip chart-tip" role="tooltip" style={position}>
      <div className="chart-tip-title">{title}</div>{children}
    </div>, card,
  ) : null;
}
