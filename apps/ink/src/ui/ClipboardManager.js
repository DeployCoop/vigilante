import React, { useState, useEffect, useCallback, useRef, createContext, useContext } from 'react';
import { Box, Text, useInput } from 'ink';
import { copyToClipboard } from '../utils/clipboard.js';

export const ClipboardContext = createContext({
  copiedToast: null,
  copyPane: () => {},
  registerPanes: () => {}
});

export const useClipboard = () => useContext(ClipboardContext);

/**
 * Strip ANSI escape codes for clean text copying
 */
export function stripAnsi(str) {
  if (typeof str !== 'string') return '';
  return str.replace(/\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g, '');
}

/**
 * Redact secret-looking content for display (R62). The clipboard itself
 * keeps the full text — copying is an explicit user action — but the toast
 * echo must never display a secret on screen (or into a screenshot/log).
 * Covers PEM private-key blocks, secret-like key=value pairs, AWS access
 * keys, GitHub tokens, JWTs, and Bearer tokens.
 */
export function redactSecrets(text) {
  if (typeof text !== 'string') return '';
  let redacted = text;
  // PEM private-key blocks (multi-line)
  redacted = redacted.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]');
  // Secret-like key=value pairs (password=..., api_key=..., token=...).
  // Only the value is redacted; the key name stays so the user can tell
  // which field was copied.
  redacted = redacted.replace(/((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth|credential|private[_-]?key)\s*[:=]\s*)[^\s"']+/gi, '$1[REDACTED]');
  // AWS access key ids
  redacted = redacted.replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED AWS KEY]');
  // GitHub classic + fine-grained tokens
  redacted = redacted.replace(/\bghp_[A-Za-z0-9]{20,}\b/g, '[REDACTED TOKEN]');
  redacted = redacted.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED TOKEN]');
  // JWTs (three base64url segments)
  redacted = redacted.replace(/\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED JWT]');
  // Bearer tokens
  redacted = redacted.replace(/(\bBearer\s+)[A-Za-z0-9._~+/-]+/g, '$1[REDACTED]');
  return redacted;
}

/**
 * Clipboard Provider that manages explicit copy actions and notifications.
 * Copying happens ONLY on an explicit keyboard action (number keys 1-9 or
 * 'c') — never on a plain mouse click (R62): the old SGR mouse tracking
 * copied the whole pane under any click, which could silently exfiltrate
 * secrets to the system clipboard.
 */
export const ClipboardProvider = ({ children, isInteractive = true }) => {
  const [copiedToast, setCopiedToast] = useState(null);
  const panesRef = useRef([]);

  // Clear toast after timeout
  useEffect(() => {
    if (!copiedToast) return;
    const timer = setTimeout(() => {
      setCopiedToast(null);
    }, 2500);
    return () => clearTimeout(timer);
  }, [copiedToast]);

  const copyPane = useCallback(async (paneOrText, title = 'Selection') => {
    let textToCopy = '';
    let paneTitle = title;

    if (typeof paneOrText === 'string') {
      textToCopy = paneOrText;
    } else if (paneOrText && typeof paneOrText.getText === 'function') {
      textToCopy = paneOrText.getText();
      paneTitle = paneOrText.title || title;
    } else if (paneOrText && paneOrText.text) {
      textToCopy = paneOrText.text;
      paneTitle = paneOrText.title || title;
    }

    const cleanText = stripAnsi(textToCopy).trim();
    if (!cleanText) return;

    await copyToClipboard(cleanText);
    // The toast echoes a redacted preview only (R62): the clipboard keeps
    // the full text (explicit user action), but secrets must never be
    // displayed in the toast.
    const toastText = redactSecrets(cleanText);
    setCopiedToast({
      title: paneTitle,
      text: toastText.length > 40 ? toastText.substring(0, 37) + '...' : toastText,
      timestamp: Date.now()
    });
  }, []);

  const registerPanes = useCallback((newPanes) => {
    panesRef.current = newPanes || [];
  }, []);

  // No mouse tracking (R62): SGR mouse mode used to copy the whole pane
  // under any click — including clicks outside any pane, which fell back
  // to the error/logs pane — silently sending arbitrary pane content to
  // the system clipboard. Copying is keyboard-only below.

  // Keyboard shortcut support: Press number keys 1-9 or 'c' to copy corresponding pane
  useInput((input, key) => {
    if (!isInteractive) return;

    const currentPanes = panesRef.current || [];
    if (currentPanes.length === 0) return;

    // Number key 1-9
    const num = parseInt(input, 10);
    if (!isNaN(num) && num >= 1 && num <= currentPanes.length) {
      const targetPane = currentPanes[num - 1];
      if (targetPane) {
        copyPane(targetPane);
      }
    } else if (input === 'c' && !key.ctrl) {
      // Copy highest priority pane (error, logs, endpoints, or first)
      const primaryPane = currentPanes.find(p => p.id === 'fatal-error' || p.id === 'logs' || p.id === 'all' || p.id === 'endpoints') || currentPanes[0];
      if (primaryPane) {
        copyPane(primaryPane);
      }
    }
  });

  return React.createElement(
    ClipboardContext.Provider,
    { value: { copiedToast, copyPane, registerPanes } },
    children
  );
};

/**
 * Toast Notification banner shown when a pane is copied
 */
export const ToastBanner = ({ toast }) => {
  if (!toast) return null;

  return React.createElement(
    Box,
    {
      marginTop: 1,
      paddingX: 2,
      paddingY: 0,
      borderStyle: 'round',
      borderColor: 'green',
      backgroundColor: 'black'
    },
    React.createElement(
      Text,
      { color: 'green', bold: true },
      '📋 Copied to Clipboard: '
    ),
    React.createElement(
      Text,
      { color: 'cyan', bold: true },
      `[${toast.title}] `
    ),
    React.createElement(
      Text,
      { color: 'gray' },
      toast.text
    )
  );
};
