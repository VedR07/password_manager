import { useCallback } from 'react';
import { useVault } from '../state/VaultContext.jsx';
import { useToast } from '../state/ToastContext.jsx';

let clearTimer = null;

async function writeClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  // Fallback for browsers without the async Clipboard API.
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  const ok = document.execCommand('copy');
  area.remove();
  if (!ok) throw new Error('copy unsupported');
}

/** Copy text; secrets are cleared from the clipboard after the configured timeout. Values are never logged. */
export function useClipboard() {
  const { settings } = useVault();
  const toast = useToast();

  return useCallback(async (text, label, { secret = false } = {}) => {
    try {
      await writeClipboard(text);
    } catch {
      toast('Could not copy — your browser blocked clipboard access.', 'error');
      return false;
    }
    const seconds = settings.clipboard_seconds;
    if (secret && seconds > 0) {
      clearTimeout(clearTimer);
      clearTimer = setTimeout(() => {
        writeClipboard('').catch(() => {}); // may fail if the page is not focused; nothing else to do
      }, seconds * 1000);
      toast(`${label} copied — clipboard clears in ${seconds}s`);
    } else {
      toast(`${label} copied`);
    }
    return true;
  }, [settings.clipboard_seconds, toast]);
}

export function clearClipboardNow() {
  clearTimeout(clearTimer);
  if (document.hasFocus()) writeClipboard('').catch(() => {});
}
