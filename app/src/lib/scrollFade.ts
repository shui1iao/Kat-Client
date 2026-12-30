/* Overflow-aware edge fades:
   - Short containers that fit without scrolling get NO top or bottom fade.
   - Long (scrollable) containers at their default top position get ONLY the
     bottom fade; once scrolled away from the top ("not at the default position"),
     the top fade appears too, and once scrolled to the very bottom the bottom
     fade disappears so the last row is completely sharp.
   - Sticky-header tables keep their header crisp and fade rows scrolling under
     the header via [data-scrolled-top="1"] only when scrollTop > 2. */

const STICKY_HEAD_SCROLL =
  '.node-table-scroll, .rule-table-scroll, .res-list, .conn-table-wrap, .log-scroll, .kernel-log-scroll, .safe-log-list';

const FADE_SCROLL =
  STICKY_HEAD_SCROLL +
  ', .nav-list, .modal > .form, .dns-addr-pop-list' +
  ', .dns-pop-records' +
  ', .policy-editor-v2 .pe-form-body, .sparkle-notes-box, .pe-candidates, .diag-list';

function updateOne(el: HTMLElement) {
  const sticky = el.matches(STICKY_HEAD_SCROLL);
  const extent = el.scrollHeight - el.clientHeight;
  const offset = el.scrollTop;
  const hasTop = extent > 2 && offset > 2;
  const hasBottom = extent > 2 && offset < extent - 2;

  const maskMode = !sticky && hasTop && hasBottom
    ? 'both'
    : !sticky && hasTop
      ? 'top'
      : hasBottom
        ? 'bottom'
        : '';

  if (maskMode) {
    if (el.dataset.scrollFade !== maskMode) el.dataset.scrollFade = maskMode;
  } else if (el.dataset.scrollFade !== undefined) {
    delete el.dataset.scrollFade;
  }

  if (sticky) {
    if (hasTop) {
      if (el.dataset.scrolledTop !== '1') el.dataset.scrolledTop = '1';
    } else if (el.dataset.scrolledTop !== undefined) {
      delete el.dataset.scrolledTop;
    }
  }
}

export function installScrollFade(): () => void {
  let raf = 0;
  const observed = new WeakSet<HTMLElement>();
  const ro = new ResizeObserver((entries) => {
    for (const { target } of entries) {
      if (target instanceof HTMLElement && target.isConnected && target.matches(FADE_SCROLL)) updateOne(target);
    }
  });

  const syncAll = () => {
    raf = 0;
    const nodes = document.querySelectorAll<HTMLElement>(FADE_SCROLL);
    for (const el of nodes) {
      if (!observed.has(el)) {
        observed.add(el);
        ro.observe(el);
      }
      updateOne(el);
    }
  };

  const scheduleSync = () => {
    if (!raf) raf = window.requestAnimationFrame(syncAll);
  };

  const onScroll = (e: Event) => {
    const el = e.target;
    if (el instanceof HTMLElement && el.matches(FADE_SCROLL)) {
      updateOne(el);
    }
  };

  // Hover colours, shadows and opacity never change the scroll extent.
  const onTransitionEnd = (e: TransitionEvent) => {
    if (/^(?:height|width|min-height|max-height|min-width|max-width|grid-template-rows|grid-template-columns|padding.*|margin.*|flex-basis)$/.test(e.propertyName)) scheduleSync();
  };

  const mo = new MutationObserver((records) => {
    for (const r of records) {
      for (const n of r.addedNodes) if (n.nodeType === 1) { scheduleSync(); return; }
      for (const n of r.removedNodes) if (n.nodeType === 1) { scheduleSync(); return; }
    }
  });
  mo.observe(document.body, { childList: true, subtree: true });

  document.addEventListener('scroll', onScroll, { capture: true, passive: true });
  document.addEventListener('transitionend', onTransitionEnd, true);
  window.addEventListener('resize', scheduleSync);
  scheduleSync();

  return () => {
    if (raf) window.cancelAnimationFrame(raf);
    ro.disconnect();
    mo.disconnect();
    document.removeEventListener('scroll', onScroll, true);
    document.removeEventListener('transitionend', onTransitionEnd, true);
    window.removeEventListener('resize', scheduleSync);
  };
}
