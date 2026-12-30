import { useCallback, type RefObject } from 'react';
import { reducedMotion } from './continuity';

const scrollBoxes = '.form, textarea, [data-scroll-fade], .pe-form-body, .pe-candidates, .dns-pop-records, .dns-addr-pop-list';

/** A dialog editor is destroyed on close (including its session and focus trap).
 * Keep only the inert last frame of that portal, never a second live editor.
 * Menus and selects own their full lifetime in usePopupMotion instead. */
export function useExitFrame<T extends HTMLElement>(ref?: RefObject<T | null>) {
  return useCallback((node: T | null) => {
    if (ref) ref.current = node;
    if (!node) return;
    return () => {
      if (ref) ref.current = null;
      if (reducedMotion() || document.hidden || document.documentElement.dataset.katWindowHidden === 'true') return;
      const scroll: [number, number, number][] = [];
      node.querySelectorAll<HTMLElement>(scrollBoxes).forEach((child, i) => {
        if (child.scrollTop || child.scrollLeft) scroll.push([i, child.scrollLeft, child.scrollTop]);
      });
      const x = node.scrollLeft, y = node.scrollTop;
      const frame = snapshot(node);
      queueMicrotask(() => {
        if (node.isConnected) return;
        document.body.appendChild(frame);
        if (x || y) frame.scrollTo({ left: x, top: y, behavior: 'instant' });
        if (scroll.length) {
          const children = frame.querySelectorAll<HTMLElement>(scrollBoxes);
          for (const [i, x, y] of scroll) children[i]?.scrollTo({ left: x, top: y, behavior: 'instant' });
        }
        const animations = frame.getAnimations({ subtree: true }).filter(a => a instanceof CSSAnimation && a.animationName.endsWith('-out'));
        const remove = () => { frame.remove(); window.clearTimeout(limit); };
        const limit = window.setTimeout(remove, 300); // Closing a hidden window pauses CSS animations.
        void Promise.allSettled(animations.map(a => a.finished)).then(remove);
      });
    };
  }, [ref]);
}

function snapshot(node: HTMLElement) {
  const g = node.cloneNode(true) as HTMLElement;
  // cloneNode copies attributes, not live form state: carry current values over
  // so the fading copy shows exactly what the user last saw.
  const live = node.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>('input, textarea, select');
  const copy = g.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>('input, textarea, select');
  live.forEach((el, i) => {
    const c = copy[i];
    if (!c) return;
    if (el instanceof HTMLSelectElement) (c as HTMLSelectElement).selectedIndex = el.selectedIndex;
    else if (el instanceof HTMLInputElement && (el.type === 'checkbox' || el.type === 'radio')) (c as HTMLInputElement).checked = el.checked;
    else c.value = el.value;
  });
  const attributes = ['id', 'role', 'tabindex', 'autofocus'];
  for (const el of [g, ...g.querySelectorAll('[id],[role],[tabindex],[autofocus]')]) {
    for (const attr of attributes) el.removeAttribute(attr);
  }
  g.setAttribute('aria-hidden', 'true');
  g.inert = true;
  g.style.pointerEvents = 'none';
  g.classList.add('kat-leaving');
  return g;
}
