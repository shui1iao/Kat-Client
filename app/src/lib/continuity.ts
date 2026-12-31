/**
 * Motion is spent where it says something.
 *  - None, or a blink: changing pages from the sidebar, live numbers, lists, hover. Seen all day; speed is the point.
 *  - Brief: tabs pan as one strip, rows unfold, menus unroll, dialogs slide from the control that opened them.
 *  - Expressive: the planet, and choosing a node. Nothing else.
 */
const PAN = { duration: 340, easing: 'cubic-bezier(0.32, 0.72, 0, 1)' };

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const LIST = '.node-table-scroll,.rule-table-scroll,.live-rules-body,.res-list,.conn-table-wrap,.log-scroll,.kernel-log-scroll,.safe-log-list,.diag-list';
const ROW = '.row,.conn-entry,.conn-proc-bucket,.conn-log-entry,.kernel-log-row,.safe-log,.unlock-row,.exit-row';
const SCROLL = `${LIST},.subs-strip,.rank-list`;

let snapshotId = 0;

/** Preserve the view, not the data behind it. Only walk paths to scroll containers;
 * for offscreen rows keep their height, not their icons, controls or detail trees. */
function copyOf(el: HTMLElement): HTMLElement {
  const root = el.getBoundingClientRect();
  const scrolled: [Element, number, number][] = [];
  const paths = new Set<Element>();
  for (const list of el.querySelectorAll(SCROLL + ',.swap-old')) {
    for (let p: Element | null = list; p && !paths.has(p); p = p.parentElement) {
      paths.add(p);
      if (p === el) break;
    }
  }
  const copyTree = (node: Element): Element => {
    if (!paths.has(node)) return node.cloneNode(true) as Element;
    const copy = node.cloneNode(false) as Element;
    const list = node.matches(LIST);
    if (node.scrollTop || node.scrollLeft) scrolled.push([copy, node.scrollLeft, node.scrollTop]);
    let skipped = 0;
    const flush = () => {
      if (!skipped) return;
      const gap = document.createElement('div');
      gap.style.height = `${skipped}px`;
      copy.append(gap);
      skipped = 0;
    };
    for (const child of node.childNodes) {
      if (child instanceof Element) {
        if (child.classList.contains('swap-old')) continue;
        if (list && child.matches(ROW)) {
          const r = child.getBoundingClientRect();
          if (r.bottom <= root.top || r.top >= root.bottom) {
            skipped += r.height;
            continue;
          }
        }
      }
      flush();
      copy.append(child instanceof Element ? copyTree(child) : child.cloneNode(true));
    }
    flush();
    return copy;
  };
  const copy = copyTree(el) as HTMLElement;
  // The live chart is unmounted during a pan. Keep the outgoing bands and
  // masks self-contained, with no duplicate IDs when the user switches back.
  const svgIds = new Map<string, string>();
  for (const node of copy.querySelectorAll('[id]')) {
    if (node.closest('.streams svg')) {
      const id = `kat-flow-copy-${++snapshotId}`;
      svgIds.set(node.id, id);
      node.id = id;
    } else node.removeAttribute('id');
  }
  if (svgIds.size) {
    // Clones start CSS animations from zero. Carry the outgoing sweep forward
    // from its current phase without adding an animation loop or a layout read.
    const source = el.querySelectorAll<SVGElement>('.streams .stream-streak');
    copy.querySelectorAll<SVGElement>('.streams .stream-streak').forEach((node, index) => {
      const anim = source[index]?.getAnimations().find(a => a instanceof CSSAnimation && a.animationName === 'kat-flow');
      const t = anim?.currentTime;
      if (typeof t === 'number' && anim?.effect) {
        node.style.animationDelay = `${(anim.effect.getTiming().delay ?? 0) - t}ms`;
      }
    });
    for (const node of copy.querySelectorAll('.streams svg :is([fill], [mask], use)')) {
      for (const attr of ['fill', 'mask', 'href']) {
        const value = node.getAttribute(attr);
        if (!value) continue;
        const ref = attr === 'href' ? value.slice(1) : value.slice(5, -1);
        const id = svgIds.get(ref);
        if (id) node.setAttribute(attr, attr === 'href' ? `#${id}` : `url(#${id})`);
      }
    }
  }
  for (const attr of ['role', 'aria-label', 'data-group', 'data-member', 'data-action', 'autofocus']) {
    copy.querySelectorAll(`[${attr}]`).forEach(n => n.removeAttribute(attr));
  }
  copy.setAttribute('aria-hidden', 'true');
  copy.inert = true;
  queueMicrotask(() => scrolled.forEach(([node, left, top]) => node.scrollTo({ left, top, behavior: 'instant' })));
  return copy;
}

export const snapshot = (el: HTMLElement | null) => (el && !reducedMotion() ? copyOf(el) : null);

/** Old and new view side by side, panning as one strip. */
export function pan(view: HTMLElement, old: HTMLElement, dir: 1 | -1) {
  const stage = view.parentElement!;
  stage.querySelectorAll('.swap-old').forEach((n) => n.remove());
  view.getAnimations().forEach((a) => a.cancel());
  old.classList.add('swap-old');
  stage.append(old);
  const by = stage.clientWidth;
  view.animate([{ transform: `translateX(${dir * by}px)` }, { transform: 'none' }], PAN);
  old.animate([{ transform: 'none' }, { transform: `translateX(${-dir * by}px)` }], { ...PAN, fill: 'forwards' }).finished.then(
    () => old.remove(),
    () => old.remove(),
  );
}

/** Remembers where the last press was, so a dialog comes from the control that opened it and returns there.
 *  Its size never changes on the way. */
let press = { x: 0, y: 0, at: -1e9 };
export function trackPress() {
  const note = (e: PointerEvent) => (press = { x: e.clientX, y: e.clientY, at: performance.now() });
  addEventListener('pointerdown', note, { capture: true, passive: true });
  return () => removeEventListener('pointerdown', note, { capture: true });
}
export function comeFromPress(el: HTMLElement | null) {
  if (!el || performance.now() - press.at > 1500) return;
  const x = press.x - innerWidth / 2;
  const y = press.y - innerHeight / 2;
  const k = 44 / Math.max(1, Math.hypot(x, y));
  el.style.setProperty('--from-x', `${(x * k).toFixed(1)}px`);
  // A tall dialog keeps 24px to the window: never start outside it.
  el.style.setProperty('--from-y', `${Math.max(-24, Math.min(24, y * k)).toFixed(1)}px`);
}
