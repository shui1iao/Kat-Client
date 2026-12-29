/** Segmented controls stretch; navigation and node selections glide at their natural size. */
export interface Box { x: number; y: number; w: number; h: number }

export const STRETCH: KeyframeAnimationOptions = { duration: 270, easing: 'linear' };
export const GLIDE = {
  nav: { duration: 140, easing: 'ease-out' },
  member: { duration: 210, easing: 'cubic-bezier(0.25, 0.1, 0.2, 1)' },
} as const;

const LEAD = 'cubic-bezier(0.3, 0, 0.2, 1)';
const SETTLE = 'cubic-bezier(0.2, 0.9, 0.25, 1)';

/** Between two boxes: mostly at the destination, still holding on to the origin.
 *  A neighbour is reached by stretching; a far one by travelling, so nothing in between gets covered. */
function reach(a: Box, b: Box): Box {
  const far = Math.max(Math.abs(b.x - a.x) / Math.max(1, a.w), Math.abs(b.y - a.y) / Math.max(1, a.h)) > 1.3 || (a.x !== b.x && a.y !== b.y);
  const edge = (from: number, to: number, leading: boolean) => from + (to - from) * (leading ? (far ? 0.9 : 0.96) : far ? 0.8 : 0.34);
  const span = (a0: number, a1: number, b0: number, b1: number) => {
    const forward = b0 + b1 > a0 + a1;
    const start = edge(a0, b0, !forward);
    return [start, edge(a1, b1, forward) - start];
  };
  const [x, w] = span(a.x, a.x + a.w, b.x, b.x + b.w);
  const [y, h] = span(a.y, a.y + a.h, b.y, b.y + b.h);
  return { x, y, w, h };
}

export function stretch(a: Box, b: Box, css: (box: Box) => Keyframe): Keyframe[] {
  return [
    { ...css(a), offset: 0, easing: LEAD },
    { ...css(reach(a, b)), offset: 0.38, easing: SETTLE },
    { ...css(b), offset: 1 },
  ];
}

export const sameBox = (a: Box | null, b: Box | null) =>
  a === b || (!!a && !!b && a.x === b.x && a.y === b.y && a.w === b.w && a.h === b.h);
