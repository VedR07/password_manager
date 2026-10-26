import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App, applyTheme, THEME_CACHE_KEY } from './App.jsx';
import './styles/app.css';

// Apply the cached theme before first paint so the lock screen does not flash.
try {
  applyTheme(localStorage.getItem(THEME_CACHE_KEY));
} catch {
  /* storage unavailable */
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
