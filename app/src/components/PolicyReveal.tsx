import { useEffect, useState, type ReactNode } from 'react';
// Keep the grid track in the document. Only remove its contents AFTER closing;
// rapid reopen cancels removal, and no independent stagger/timer moves scroll.
export function PolicyReveal({ open, children }: { open: boolean; children: ReactNode | (() => ReactNode) }) {
  const [retained, setRetained] = useState(open);
  useEffect(() => {
    if (open) {
      setRetained(true);
      return;
    }
    if (!retained) return;
    const timer = setTimeout(
      () => setRetained(false),
      window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 340,
    );
    return () => clearTimeout(timer);
  }, [open, retained]);
  const mounted = open || retained;
  return (
    <div className={'pc-reveal' + (open ? ' open' : '')} aria-hidden={!open} inert={!open}>
      <div className="pc-reveal-inner" style={{ visibility: mounted ? 'visible' : 'hidden' }}>
        {mounted ? (typeof children === 'function' ? children() : children) : null}
      </div>
    </div>
  );
}
