import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App, applyTheme, THEME_CACHE_KEY } from './App.jsx';
import './styles/app.css';


try {
  applyTheme(localStorage.getItem(THEME_CACHE_KEY));
} catch {
  
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
