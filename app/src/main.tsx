import { useLayoutEffect } from 'react';
import { firstContentCommitted } from './lib/nativeBackdrop';
import { createRoot } from 'react-dom/client';
import App from './App';
import { ErrorBoundary } from './components/ErrorBoundary';
import './design/tokens.css';
import './design/shell.css';
import './design/components.css';
import './design/pages.css';

function CommittedWindow() {
  useLayoutEffect(() => { void firstContentCommitted().catch(() => {}); }, []);
  return <ErrorBoundary><App /></ErrorBoundary>;
}

createRoot(document.getElementById('root')!).render(
  <CommittedWindow />,
);
