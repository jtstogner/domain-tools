import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { openExternalUrl } from "./lib/api";
import "./index.css";

// Disable native WebView/browser right-click menu (e.g., Inspect Element, View Source, Reload)
document.addEventListener(
  "contextmenu",
  (event) => {
    event.preventDefault();
  },
  { capture: true },
);

// Route external target="_blank" links in desktop WebView to the OS default browser
document.addEventListener(
  "click",
  (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const anchor = target.closest('a[target="_blank"]');
    if (!(anchor instanceof HTMLAnchorElement)) return;
    const href = anchor.getAttribute("href") ?? "";
    if (!/^https?:\/\//i.test(href.trim())) return;
    event.preventDefault();
    void openExternalUrl(href).catch(() => {});
  },
  { capture: true },
);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
